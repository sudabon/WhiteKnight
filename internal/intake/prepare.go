package intake

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/sudabon/whiteknight/internal/project"
)

type prepared struct {
	*upload
	entryCount     int
	fileCount      int
	extractedBytes int64
	format         string
	version        string
}

func (s *Service) prepare(ctx context.Context, u *upload) (_ prepared, retErr error) {
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	defer u.release()
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		if errors.Is(retErr, context.DeadlineExceeded) {
			retErr = &Error{Code: zipLimit, Limit: "prepare timeout", LimitValue: int64(s.config.Timeout),
				Message: fmt.Sprintf("prepare timeout exceeded (configured value: %s)", s.config.Timeout)}
		}
		if err := u.stage.Cleanup(); err != nil {
			retErr = fmt.Errorf("clean up failed preparation: %w", err)
		}
	}()

	result := prepared{upload: u}
	zipFile, err := os.Open(filepath.Join(u.stage.dir, zipName)) // #nosec G304 -- Fixed name in private staging.
	if err != nil {
		return prepared{}, fmt.Errorf("open staged zip: %w", err)
	}
	defer func() { _ = zipFile.Close() }()
	plan, err := precheck(ctx, s.config, zipFile, u.zip.size, &result.entryCount)
	if state := requestStateFrom(ctx); state != nil {
		state.entries = result.entryCount
	}
	if err != nil {
		return prepared{}, err
	}
	result.fileCount = plan.fileCount
	result.extractedBytes, err = extract(ctx, s.config, plan, u.stage, u.zip.size)
	if err != nil {
		return prepared{}, err
	}
	openAPI, err := os.Open(filepath.Join(u.stage.dir, openAPIName)) // #nosec G304 -- Fixed name in private staging.
	if err != nil {
		return prepared{}, fmt.Errorf("open staged OpenAPI: %w", err)
	}
	defer func() { _ = openAPI.Close() }()
	data, err := io.ReadAll(contextReader{ctx, io.LimitReader(openAPI, u.openAPI.size)})
	if err != nil {
		return prepared{}, fmt.Errorf("read staged OpenAPI: %w", err)
	}
	result.format, result.version, err = checkOpenAPI(ctx, data)
	if ctx.Err() != nil {
		return prepared{}, ctx.Err()
	}
	if err != nil {
		return prepared{}, err
	}
	succeeded = true
	return result, nil
}

// Prepare validates and extracts the upload without making it visible to a project.
func (s *Service) Prepare(ctx context.Context, received project.Upload) (project.Staged, error) {
	u, ok := received.(*upload)
	if !ok {
		return nil, errors.New("intake: unrecognized upload")
	}
	result, err := s.prepare(ctx, u)
	if err != nil {
		return nil, err
	}
	return &Staged{prepared: result, service: s}, nil
}
