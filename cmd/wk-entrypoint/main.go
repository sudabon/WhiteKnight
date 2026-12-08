//go:build linux || darwin

package main

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/sudabon/whiteknight/internal/deploy/preflight"
)

const serverPath = "/usr/local/bin/wk-server"

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stderr, preflight.Check, syscall.Exec))
}

func run(args, env []string, stderr io.Writer, check func(func(error)) error, exec func(string, []string, []string) error) int {
	if len(args) > 0 && args[0] == "serve" {
		err := check(func(err error) { _, _ = fmt.Fprintf(stderr, "warning: %v\n", err) })
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if err := exec(serverPath, append([]string{serverPath}, args...), env); err != nil {
		_, _ = fmt.Fprintf(stderr, "server_exec_failed %q\n", serverPath)
		return 1
	}
	return 0
}
