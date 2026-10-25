//go:build bitgote_fastkdf

package vault

import "testing"

// This file is only for make test. Creating, opening and saving a vault at
// the real work factor takes seconds under -race, and the cli tests do it
// hundreds of times: together they went over go test's 10 minute timeout.
//
// It lowers the cost of every vault the process writes, so it must never
// reach a binary a person runs. Without the tag it doesn't exist; with the
// tag, a binary that is not a test refuses to start. The real default is
// checked by make test-kdf, which runs without the tag.
func init() {
	if !testing.Testing() {
		panic("vault: built with the bitgote_fastkdf tag, which weakens the key derivation and is only for tests")
	}
	scryptWorkFactor = 10
}
