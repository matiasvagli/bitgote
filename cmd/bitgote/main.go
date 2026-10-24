// Command bitgote is a secrets broker for AI agents: the agent writes
// {{bitgote:project/env/NAME}} and never sees the value.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "bitgote: not implemented yet")
	os.Exit(1)
}
