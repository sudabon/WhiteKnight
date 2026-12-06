package main

import (
	"context"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(runCLI(context.Background(), os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr))
}

func runCLI(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: server <serve|gen-operator-token>")
		return 1
	}

	switch args[0] {
	case "gen-operator-token":
		if err := runGenOperatorToken(args[1:], stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "serve":
		return runServe(ctx, lookupEnv, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q (expected serve or gen-operator-token)\n", args[0])
		return 1
	}
}
