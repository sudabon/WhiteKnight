package checks

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// RunPropose validates and orders the candidates returned by a static Check.
func RunPropose(ctx context.Context, check Check, m *model.CanonicalModel) ([]Candidate, error) {
	return runPropose(ctx, check, m, candidateID)
}

func runPropose(ctx context.Context, check Check, m *model.CanonicalModel, deriveID func(candidateIdentity) string) (result []Candidate, err error) {
	var class model.VulnClass
	defer func() {
		if recover() != nil {
			result = nil
			err = fmt.Errorf("Check %q (%T): panic during Propose", class, check)
		}
	}()

	class = check.Class()
	if !class.Valid() {
		return nil, fmt.Errorf("invalid Check class %q", class)
	}
	proposed, err := check.Propose(ctx, m)
	if err != nil {
		return nil, fmt.Errorf("Check %q Propose: %w", class, err)
	}

	seen := make(map[string]candidateIdentity, len(proposed))
	result = make([]Candidate, 0, len(proposed))
	for i, candidate := range proposed {
		if err := validateCandidate(candidate, class, m); err != nil {
			return nil, fmt.Errorf("Check %q candidate %d: %w", class, i, err)
		}
		key := candidateIdentityOf(candidate)
		candidate.ID = deriveID(key)
		if prior, ok := seen[candidate.ID]; ok {
			if prior != key {
				return nil, fmt.Errorf("Check %q candidate %d: ID collision for %q", class, i, candidate.ID)
			}
			continue
		}
		seen[candidate.ID] = key
		source := *candidate.SourceRef
		candidate.SourceRef = &source
		candidate.RuleIDs = slices.Clone(candidate.RuleIDs)
		result = append(result, candidate)
	}
	slices.SortFunc(result, func(a, b Candidate) int { return strings.Compare(a.ID, b.ID) })
	return result, nil
}

func validateCandidate(c Candidate, class model.VulnClass, m *model.CanonicalModel) error {
	if c.Class != class {
		return fmt.Errorf("candidate class %q differs from Check class %q", c.Class, class)
	}
	if _, ok := m.EndpointByID(c.Endpoint.ID); !ok {
		return fmt.Errorf("unknown endpoint %q", c.Endpoint.ID)
	}
	if c.SourceRef == nil {
		return errors.New("SourceRef is required")
	}
	if err := c.SourceRef.Validate(); err != nil {
		return fmt.Errorf("invalid SourceRef: %w", err)
	}
	if strings.TrimSpace(c.Rationale) == "" {
		return errors.New("rationale must not be blank")
	}
	if !c.Tentative.Valid() {
		return errors.New("tentative severity must be info, low, medium, high, or critical")
	}
	return nil
}

type candidateIdentity struct {
	class         model.VulnClass
	endpointID    string
	file          string
	line          int
	discriminator string
}

func candidateIdentityOf(c Candidate) candidateIdentity {
	return candidateIdentity{
		class:         c.Class,
		endpointID:    c.Endpoint.ID,
		file:          c.SourceRef.File,
		line:          c.SourceRef.Line,
		discriminator: c.Discriminator,
	}
}

// CandidateID deterministically derives a candidate's identifier from its
// class, endpoint ID, source location (file and line), and discriminator.
func CandidateID(c Candidate) string {
	return candidateID(candidateIdentityOf(c))
}

func candidateID(key candidateIdentity) string {
	var data []byte
	for _, value := range []string{string(key.class), key.endpointID, key.file, strconv.Itoa(key.line), key.discriminator} {
		// Prefix each field with its byte length as a big-endian uint64.
		data = binary.BigEndian.AppendUint64(data, uint64(len(value)))
		data = append(data, value...)
	}
	sum := sha256.Sum256(data)
	return string(key.class) + "-" + hex.EncodeToString(sum[:8])
}
