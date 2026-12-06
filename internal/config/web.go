package config

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// OpenWebDir opens the optional web build directory and validates its entry
// point. The caller owns the returned root. A nil root disables web serving.
func (c Config) OpenWebDir() (*os.Root, error) {
	if c.WebDir == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(c.WebDir)
	if err != nil {
		return nil, fmt.Errorf("WK_WEB_DIR: %w", err)
	}
	if err := checkWebIndex(root); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("WK_WEB_DIR: read index.html: %w", err)
	}
	return root, nil
}

func checkWebIndex(root *os.Root) error {
	info, err := root.Stat("index.html")
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	file, err := root.Open("index.html")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	var firstByte [1]byte
	_, err = file.Read(firstByte[:])
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
