//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestEntrypoint(t *testing.T) {
	for _, test := range []struct {
		args      []string
		checkErr  error
		wantCheck bool
	}{
		{args: []string{"serve"}, wantCheck: true},
		{args: []string{"gen-operator-token", "--id", "x"}},
		{args: []string{"serve"}, wantCheck: true, checkErr: errors.New(`data_root_missing "/var/lib/whiteknight"`)},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			var checked, executed bool
			env := []string{"WK_KEKS=test-only-keystub"}
			status := run(test.args, env, &stderr, func(warn func(error)) error {
				checked = true
				return test.checkErr
			}, func(path string, argv []string, gotEnv []string) error {
				executed = true
				if path != "/usr/local/bin/wk-server" ||
					!reflect.DeepEqual(argv, append([]string{path}, test.args...)) || !reflect.DeepEqual(gotEnv, env) {
					t.Errorf("unexpected exec arguments: %q %q", path, argv)
				}
				return nil
			})
			if checked != test.wantCheck || executed != (test.checkErr == nil) {
				t.Fatalf("preflight called = %t, exec called = %t", checked, executed)
			}
			if test.checkErr != nil {
				if status != 1 || strings.TrimSpace(stderr.String()) != test.checkErr.Error() {
					t.Fatalf("exit = %d, stderr = %q", status, stderr.String())
				}
			} else if status != 0 || stderr.Len() != 0 {
				t.Fatalf("exit = %d, stderr = %q", status, stderr.String())
			}
		})
	}
}
