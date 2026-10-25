// Command bitgote is a secrets broker for AI agents: the agent writes
// {{bitgote:project/env/NAME}} and never sees the value.
package main

import (
	"os"

	"github.com/matiasvagli/bitgote/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
