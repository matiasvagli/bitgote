package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"filippo.io/age"

	"github.com/matiasvagli/bitgote/internal/secret"
)

const formatVersion = 1

// Variables only so tests can lower them.
var (
	// scryptWorkFactor is log2 of the scrypt cost for new files: 2^18 is
	// about a second and 256 MiB.
	scryptWorkFactor = 18
	// maxScryptWorkFactor caps what Open accepts, so a damaged header can't
	// ask for gigabytes of memory.
	maxScryptWorkFactor = 20
	// maxFileSize bounds the ciphertext, and so the plaintext too.
	maxFileSize int64 = 16 << 20
)

var sealRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// fileJSON is the plaintext inside vault.age.
type fileJSON struct {
	Version int                  `json:"version"`
	Secrets map[string]entryJSON `json:"secrets"`
	Seals   map[string]string    `json:"seals,omitempty"`
}

type entryJSON struct {
	Value     []byte    `json:"value"`
	Previous  []byte    `json:"previous,omitempty"`
	Origin    string    `json:"origin"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type contents struct {
	secrets map[secret.Ref]secret.Secret
	seals   map[string]string
}

// encode returns the encrypted file. Wiping the plaintext copies is best
// effort: encoding/json and age keep buffers of their own.
func encode(c contents, pass []byte) ([]byte, error) {
	f := fileJSON{
		Version: formatVersion,
		Secrets: make(map[string]entryJSON, len(c.secrets)),
		Seals:   c.seals,
	}
	defer wipe(f.Secrets)
	for ref, s := range c.secrets {
		f.Secrets[ref.String()] = entryJSON{
			Value:     s.Value.Reveal(),
			Previous:  s.Previous.Reveal(),
			Origin:    string(s.Origin),
			CreatedAt: s.CreatedAt,
			UpdatedAt: s.UpdatedAt,
		}
	}
	plain, err := json.Marshal(f)
	if err != nil {
		return nil, fmt.Errorf("encode vault: %w", err)
	}
	defer clear(plain)

	r, err := age.NewScryptRecipient(string(pass))
	if err != nil {
		return nil, ErrInvalidPassphrase
	}
	r.SetWorkFactor(scryptWorkFactor)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		return nil, fmt.Errorf("encrypt vault: %w", err)
	}
	if _, err := w.Write(plain); err != nil {
		return nil, fmt.Errorf("encrypt vault: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("encrypt vault: %w", err)
	}
	if int64(buf.Len()) > maxFileSize {
		return nil, fmt.Errorf("%w: %d bytes, the limit is %d", ErrTooLarge, buf.Len(), maxFileSize)
	}
	return buf.Bytes(), nil
}

func decode(ciphertext, pass []byte) (contents, error) {
	id, err := age.NewScryptIdentity(string(pass))
	if err != nil {
		return contents{}, ErrInvalidPassphrase
	}
	id.SetMaxWorkFactor(maxScryptWorkFactor)
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		return contents{}, decryptErr(err)
	}
	plain, err := io.ReadAll(r)
	defer clear(plain)
	if err != nil {
		return contents{}, fmt.Errorf("%w: payload does not authenticate", ErrCorrupt)
	}
	return parse(plain)
}

// decryptErr drops age's message: header parse errors quote the offending
// line, and a vault replaced by a plaintext file would get echoed.
func decryptErr(err error) error {
	var noMatch *age.NoIdentityMatchError
	if !errors.As(err, &noMatch) {
		return fmt.Errorf("%w: invalid age header or work factor above 2^%d", ErrCorrupt, maxScryptWorkFactor)
	}
	if len(noMatch.StanzaTypes) == 1 && noMatch.StanzaTypes[0] == "scrypt" {
		return ErrWrongPassphrase
	}
	return fmt.Errorf("%w: not encrypted with a passphrase", ErrCorrupt)
}

func parse(plain []byte) (contents, error) {
	var f fileJSON
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	err := dec.Decode(&f)
	defer wipe(f.Secrets)
	if err != nil {
		return contents{}, jsonErr(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return contents{}, fmt.Errorf("%w: data after the json document", ErrCorrupt)
	}
	if f.Version != formatVersion {
		return contents{}, fmt.Errorf("%w: unsupported format version %d", ErrCorrupt, f.Version)
	}

	c := contents{
		secrets: make(map[secret.Ref]secret.Secret, len(f.Secrets)),
		seals:   make(map[string]string, len(f.Seals)),
	}
	for key, e := range f.Secrets {
		ref, err := secret.ParseRef(key)
		if err != nil {
			return contents{}, fmt.Errorf("%w: invalid secret reference", ErrCorrupt)
		}
		s, err := fromEntry(ref, e)
		if err != nil {
			return contents{}, fmt.Errorf("%w: %s: %w", ErrCorrupt, ref, err)
		}
		c.secrets[ref] = s
	}
	for project, fp := range f.Seals {
		if err := checkSeal(project, fp); err != nil {
			return contents{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		c.seals[project] = fp
	}
	return c, nil
}

func fromEntry(ref secret.Ref, e entryJSON) (secret.Secret, error) {
	v, err := secret.NewValue(e.Value)
	if err != nil {
		return secret.Secret{}, err
	}
	s := secret.Secret{
		Ref:       ref,
		Value:     v,
		Origin:    secret.Origin(e.Origin),
		CreatedAt: e.CreatedAt,
		UpdatedAt: e.UpdatedAt,
	}
	if len(e.Previous) > 0 {
		if s.Previous, err = secret.NewValue(e.Previous); err != nil {
			return secret.Secret{}, fmt.Errorf("previous value: %w", err)
		}
	}
	return s, checkSecret(s)
}

// jsonErr keeps only the offset: encoding/json messages can quote the
// input, and here the input is secret material.
func jsonErr(err error) error {
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) {
		return fmt.Errorf("%w: invalid json at byte %d", ErrCorrupt, syntax.Offset)
	}
	return fmt.Errorf("%w: unexpected json structure", ErrCorrupt)
}

func wipe(entries map[string]entryJSON) {
	for _, e := range entries {
		clear(e.Value)
		clear(e.Previous)
	}
}
