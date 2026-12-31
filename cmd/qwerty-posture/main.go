package main

import (
	"os"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/cli"
	"github.com/ldgnu/qwerty-posture/internal/guard"
)

var version = "0.1.0"

func main() {
	cli.Version = version
	if !hasNoNice(os.Args[1:]) {
		_ = guard.SetNice19()
	}
	os.Exit(cli.Run(os.Args[1:]))
}

func hasNoNice(args []string) bool {
	for _, a := range args {
		if a == "--no-nice" || strings.HasPrefix(a, "--no-nice=") {
			return true
		}
	}
	return false
}
