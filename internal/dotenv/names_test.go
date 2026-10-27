package dotenv

import (
	"bytes"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"testing"
)

// countingFolder finds pattern and counts the calls: each call to the real
// redactor costs every pattern, whatever the input.
type countingFolder struct {
	pattern []byte
	calls   int
}

func (f *countingFolder) ContainsFold(in []byte) bool {
	f.calls++
	return bytes.Contains(in, f.pattern)
}

// rawsNamed gives n entries, NAME0 to NAME<n-1>, on lines 1 to n. The ones
// in held are named NAME<i>_HELD.
func rawsNamed(n int, held ...int) []raw {
	raws := make([]raw, n)
	for i := range raws {
		raws[i] = raw{name: fmt.Sprintf("NAME%d", i), line: i + 1}
	}
	for _, i := range held {
		raws[i].name += "_HELD"
	}
	return raws
}

// heldLines runs markHolders and gives the lines it marked.
func heldLines(f folder, raws []raw) ([]int, error) {
	held := make([]bool, len(raws))
	if _, err := markHolders(f, raws, held); err != nil {
		return nil, err
	}
	var lines []int
	for i, h := range held {
		if h {
			lines = append(lines, raws[i].line)
		}
	}
	return lines, nil
}

// The names are checked together: as many calls for one name as for
// MaxEntries, which used to take minutes with long values.
func TestMarkHoldersCallsDontGrow(t *testing.T) {
	for _, n := range []int{1, MaxEntries} {
		f := &countingFolder{pattern: []byte("HELD")}
		if lines, err := heldLines(f, rawsNamed(n)); err != nil || lines != nil || f.calls != 1 {
			t.Errorf("%d names: %d calls, %v, %v; want 1 call, nothing marked and no error", n, f.calls, lines, err)
		}
	}
}

// Only the halves with a match are looked into: each name that holds a value
// costs a walk down, not a call per name.
func TestMarkHolders(t *testing.T) {
	tests := []struct {
		name      string
		held      []int
		pattern   string
		wantLines []int
	}{
		{"none", nil, "HELD", nil},
		{"first", []int{0}, "HELD", []int{1}},
		{"middle", []int{500}, "HELD", []int{501}},
		{"last", []int{MaxEntries - 1}, "HELD", []int{MaxEntries}},
		{"two", []int{700, 300}, "HELD", []int{301, 701}},
		{"three, side by side", []int{1, 2, 3}, "HELD", []int{2, 3, 4}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &countingFolder{pattern: []byte(tt.pattern)}
			lines, err := heldLines(f, rawsNamed(MaxEntries, tt.held...))
			if err != nil {
				t.Fatalf("error = %v, want none", err)
			}
			if !slices.Equal(lines, tt.wantLines) {
				t.Errorf("marked lines %v, want %v", lines, tt.wantLines)
			}
			if maxCalls := 1 + 2*len(tt.held)*bits.Len(uint(MaxEntries)); f.calls > maxCalls {
				t.Errorf("%d calls, want at most %d", f.calls, maxCalls)
			}
		})
	}
}

// Names and values have no NUL, so a match across two names can't happen; if
// it did, no name could be left out alone and the file is refused.
func TestMarkHoldersAcrossNames(t *testing.T) {
	f := &countingFolder{pattern: []byte("NAME0\x00NAME1")}
	_, err := heldLines(f, rawsNamed(MaxEntries))
	var le *LineError
	if !errors.Is(err, ErrNameHoldsValue) || !errors.As(err, &le) || le.Line != 1 {
		t.Errorf("error = %v, want %v on line 1", err, ErrNameHoldsValue)
	}
}
