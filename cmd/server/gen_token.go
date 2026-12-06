package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/config"
)

func runGenOperatorToken(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("gen-operator-token", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var id string
	fs.StringVar(&id, "id", "", "operator ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if id == "" {
		return errors.New("--id is required")
	}
	if err := config.ValidateOperatorID(id); err != nil {
		return err
	}

	token, hashHex, err := auth.GenerateToken()
	if err != nil {
		return err
	}

	_, err = fmt.Fprintf(stdout,
		"token: %s\n\n# Add this entry to your operators YAML file:\noperators:\n  - id: %s\n    token_sha256: %q\n",
		token, id, hashHex,
	)
	return err
}
