// Command artemisia is the Artemisia entry point: a database-free terminal
// harness for authorized web/mobile application security testing.
package main

import (
	"os"

	"github.com/Autumn-27/artemisia/cli"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.Run(os.Args[1:], version))
}
