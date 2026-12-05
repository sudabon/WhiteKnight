package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

const (
	reservedOperatorID = "system"
	sha256HexLen       = 64
)

var operatorIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Operator represents a single authenticated operator entry from the operators YAML file.
type Operator struct {
	ID          string
	TokenSHA256 [32]byte
}

type operatorsFileSchema struct {
	Operators []operatorEntry `yaml:"operators"`
}

type operatorEntry struct {
	ID          string `yaml:"id"`
	TokenSHA256 string `yaml:"token_sha256"`
}

// ValidateOperatorID checks whether id conforms to the operator ID specification
// and is not a reserved value.
func ValidateOperatorID(id string) error {
	if id == reservedOperatorID {
		return fmt.Errorf("operator id %q is reserved", id)
	}
	if !operatorIDPattern.MatchString(id) {
		return fmt.Errorf("operator id %q must match ^[a-z0-9][a-z0-9._-]{0,63}$", id)
	}
	return nil
}

// LoadOperators reads and validates the operator configuration YAML file at path.
// Returned errors never contain configured hash values or raw token strings.
func LoadOperators(path string) ([]Operator, error) {
	if path == "" {
		return nil, errors.New("operators file path is empty")
	}
	data, err := os.ReadFile(path) //nolint:gosec // path comes from trusted operator config WK_OPERATORS_FILE
	if err != nil {
		return nil, fmt.Errorf("read operators file: %w", err)
	}
	return ParseOperators(data)
}

// ParseOperators parses and validates YAML operator configuration bytes.
// Returned errors never contain configured hash values or raw token strings.
func ParseOperators(data []byte) ([]Operator, error) {
	var doc operatorsFileSchema
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		// Avoid leaking raw YAML scalar values (such as plaintext tokens) in error messages.
		return nil, errors.New("operators file: invalid YAML structure")
	}

	if len(doc.Operators) == 0 {
		return nil, errors.New("operators file must define at least one operator")
	}

	seenIDs := make(map[string]struct{}, len(doc.Operators))
	seenHashes := make(map[[32]byte]struct{}, len(doc.Operators))
	ops := make([]Operator, 0, len(doc.Operators))

	for i, entry := range doc.Operators {
		if err := ValidateOperatorID(entry.ID); err != nil {
			return nil, fmt.Errorf("operators[%d]: %w", i, err)
		}
		if _, dup := seenIDs[entry.ID]; dup {
			return nil, fmt.Errorf("operators[%d]: duplicate operator id %q", i, entry.ID)
		}
		seenIDs[entry.ID] = struct{}{}

		hashBytes, err := decodeSHA256Hex(entry.TokenSHA256)
		if err != nil {
			// Intentionally omit entry.TokenSHA256 so plaintext secrets or hashes never leak.
			return nil, fmt.Errorf("operators[%d] (%s): token_sha256 must be a 64-character hexadecimal SHA-256 digest", i, entry.ID)
		}
		if _, dup := seenHashes[hashBytes]; dup {
			return nil, fmt.Errorf("operators[%d] (%s): duplicate token_sha256", i, entry.ID)
		}
		seenHashes[hashBytes] = struct{}{}

		ops = append(ops, Operator{
			ID:          entry.ID,
			TokenSHA256: hashBytes,
		})
	}

	return ops, nil
}

func decodeSHA256Hex(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != sha256HexLen {
		return out, errors.New("invalid length")
	}
	decoded, err := hex.DecodeString(s)
	if err != nil || len(decoded) != 32 {
		return out, errors.New("invalid hex")
	}
	copy(out[:], decoded)
	return out, nil
}
