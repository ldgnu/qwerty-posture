package main

import (
	"os"

	"github.com/ldgnu/qwerty-posture/internal/cli"
)

var version = "0.1.0"

func main() {
	cli.Version = version
	os.Exit(cli.Run(os.Args[1:]))
}
