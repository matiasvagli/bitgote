package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// An error names a provider's variable only when its name holds no value
// of the response: the proxy can't redact a value it hasn't read yet, and
// the error reaches the agent and the audit log.
func TestFetchErrorNameHoldsValue(t *testing.T) {
	const val = "hunter2hunter2"
	vercel := func(envs string) string { return `{"envs":[` + envs + `]}` }
	tests := []struct {
		name    string
		src     Source
		body    string
		rename  map[string]string
		wantErr error
	}{
		{name: "invalid name", src: railwaySrc,
			body: `{"data":{"variables":{"DB_PASS":"` + val + `","x-hunter2hunter2":"fake-value-123"}}}`, wantErr: ErrBadName},
		{name: "invalid name in base64", src: railwaySrc,
			body: `{"data":{"variables":{"DB_PASS":"` + val + `","x-aHVudGVyMmh1bnRlcjI":"fake-value-123"}}}`, wantErr: ErrBadName},
		{name: "not a string, value after it", src: railwaySrc,
			body: `{"data":{"variables":{"HUNTER2HUNTER2":12345678,"DB_PASS":"` + val + `"}}}`, wantErr: ErrBadResponse},
		{name: "not a string, an object", src: railwaySrc,
			body: `{"data":{"variables":{"HUNTER2HUNTER2":{"a":"b"},"DB_PASS":"` + val + `"}}}`, wantErr: ErrBadResponse},
		{name: "duplicate, value after it", src: railwaySrc,
			body: `{"data":{"variables":{"HUNTER2HUNTER2":"fake-first-value","HUNTER2HUNTER2":"fake-second-value","DB_PASS":"` + val + `"}}}`, wantErr: ErrDuplicateName},
		{name: "invalid value, value after it", src: railwaySrc,
			body: `{"data":{"variables":{"HUNTER2HUNTER2":"fake\u0000value-xx","DB_PASS":"` + val + `"}}}`, wantErr: ErrBadValue},
		{name: "renamed onto a name that holds a value", src: railwaySrc,
			body:   `{"data":{"variables":{"HUNTER2HUNTER2":"fake-value-123","DB_PASS":"` + val + `","OLD":"fake-value-456"}}}`,
			rename: map[string]string{"OLD": "HUNTER2HUNTER2"}, wantErr: ErrDuplicateName},
		{name: "vercel unknown type, value after it", src: Vercel{Project: "web", Target: "production"},
			body: vercel(`{"key":"HUNTER2HUNTER2","value":"fake-value-123","type":"fancy","target":"production"},
				{"key":"DB_PASS","value":"` + val + `","type":"plain","target":"production"}`), wantErr: ErrBadResponse},
		{name: "vercel unknown type holds its own value", src: Vercel{Project: "web", Target: "production"},
			body: vercel(`{"key":"HUNTER2HUNTER2","value":"` + val + `","type":"fancy","target":"production"}`), wantErr: ErrBadResponse},
		{name: "a value of eight bytes", src: railwaySrc,
			body: `{"data":{"variables":{"PW":"pass1234","x-pass1234":"fake-value-123"}}}`, wantErr: ErrBadName},
		{name: "vercel no value, value after it", src: Vercel{Project: "web", Target: "production"},
			body: vercel(`{"key":"HUNTER2HUNTER2","type":"plain","target":"production"},
				{"key":"DB_PASS","value":"` + val + `","type":"plain","target":"production"}`), wantErr: ErrBadResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{okJSON(tt.body)}}
			got, err := Fetch(context.Background(), tt.src, d.do, tt.rename)
			if !errors.Is(err, tt.wantErr) || got != nil {
				t.Fatalf("err = %v, want %v and no entries", err, tt.wantErr)
			}
			msg := strings.ToLower(err.Error())
			for _, frag := range []string{val, "hunter2", "ahvudgvymmh1bnrlcji", "pass1234"} {
				if strings.Contains(msg, frag) {
					t.Errorf("error shows a value: %v", err)
				}
			}
			if !strings.Contains(msg, "holds a value") {
				t.Errorf("err = %v, want it to say a name holds a value", err)
			}
		})
	}
}

// The same errors still name a variable whose name holds no value. Short
// and system values are not redacted, so they don't count.
func TestFetchErrorNamesTheVariable(t *testing.T) {
	for _, body := range []string{
		`{"data":{"variables":{"DB_PASS":"hunter2hunter2","DEBUG":"1","x-name":"fake-value-123"}}}`,
		`{"data":{"variables":{"x-name":12345678,"DB_PASS":"hunter2hunter2"}}}`,
		`{"data":{"variables":{"x-name":"fake\u0000value-xx","DB_PASS":"hunter2hunter2"}}}`,
		`{"data":{"variables":{"RAILWAY_ENVIRONMENT_NAME":"x-name-production","x-name-production":"fake-value-123"}}}`,
	} {
		d := &fakeDoer{replies: []reply{okJSON(body)}}
		_, err := Fetch(context.Background(), railwaySrc, d.do, nil)
		if err == nil || !strings.Contains(err.Error(), `"x-name`) || strings.Contains(err.Error(), "holds a value") {
			t.Errorf("%s: err = %v, want it to name x-name", body, err)
		}
	}
}

// A system variable is neither stored nor redacted, but its value is still
// checked: the response is not what the adapter expects.
func TestFetchSystemValueIsChecked(t *testing.T) {
	d := &fakeDoer{replies: []reply{okJSON(`{"data":{"variables":{"RAILWAY_X":"a\u0000b"}}}`)}}
	if _, err := Fetch(context.Background(), railwaySrc, d.do, nil); !errors.Is(err, ErrBadValue) {
		t.Errorf("err = %v, want ErrBadValue", err)
	}
}

func TestFieldUnexpectedState(t *testing.T) {
	for _, st := range []State{0, Short, State(99)} {
		if _, err := (field{name: "X", state: st, value: "fake-value-123"}).entry(); !errors.Is(err, ErrBadResponse) {
			t.Errorf("state %v: err = %v, want ErrBadResponse", st, err)
		}
	}
}

// encoding/json already replaces invalid UTF-8, so no adapter sends it:
// entry refuses it anyway, also in a short value.
func TestFieldInvalidUTF8(t *testing.T) {
	for _, st := range []State{Readable, System} {
		for _, v := range []string{"\xff", "fake-\xffvalue-123"} {
			if _, err := (field{name: "X", state: st, value: v}).entry(); !errors.Is(err, ErrBadValue) {
				t.Errorf("state %v, %q: err = %v, want ErrBadValue", st, v, err)
			}
		}
	}
}
