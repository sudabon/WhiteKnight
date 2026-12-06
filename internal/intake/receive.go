package intake

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sudabon/whiteknight/internal/project"
)

const (
	maxParts      = 32
	maxFieldBytes = 1 << 20
)

type original struct {
	size   int64
	sha256 [sha256.Size]byte
}

type upload struct {
	stage   staging
	fields  map[string][]string
	zip     original
	openAPI original
	release func()
}

func (u *upload) Fields() map[string][]string { return u.fields }

func (u *upload) Discard() {
	_ = u.stage.Cleanup()
	u.release()
}

// Receive streams the authenticated request's multipart parts to private staging.
func (s *Service) Receive(ctx context.Context, r *http.Request) (_ project.Upload, retErr error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case s.slots <- struct{}{}:
	}
	release := sync.OnceFunc(func() { <-s.slots })
	succeeded := false
	defer func() {
		if !succeeded {
			release()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType != "multipart/form-data" {
		return nil, invalidMultipart()
	}
	requestLimit := s.requestLimit()
	if r.ContentLength > requestLimit {
		return nil, limitError("request_too_large", "", "request bytes", requestLimit)
	}
	state := requestStateFrom(ctx)
	var writer http.ResponseWriter
	if state != nil {
		writer = state.writer
	}
	r.Body = http.MaxBytesReader(writer, r.Body, requestLimit)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, invalidMultipart()
	}
	stage, err := newStaging(s.config.SourcesDir)
	if err != nil {
		return nil, fmt.Errorf("create intake staging: %w", err)
	}
	defer func() {
		if !succeeded {
			if cleanupErr := stage.Cleanup(); cleanupErr != nil {
				retErr = fmt.Errorf("clean up failed upload: %w", cleanupErr)
			}
		}
	}()

	u := &upload{stage: stage, fields: make(map[string][]string), release: release}
	var zipSeen, openAPISeen bool
	var fieldBytes int64
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		part, err := mr.NextRawPart()
		if err == io.EOF { //nolint:errorlint // A wrapped EOF means the final boundary is missing.
			break
		}
		if err != nil {
			return nil, multipartError(ctx, err)
		}
		if count >= maxParts {
			return nil, limitError("request_too_large", "", "multipart parts", maxParts)
		}
		name := part.FormName()
		switch name {
		case "source_zip":
			if zipSeen {
				return nil, duplicatePart(name)
			}
			zipSeen = true
			u.zip, err = receiveFile(ctx, part, filepath.Join(stage.dir, zipName), s.config.MaxZipBytes, "source_zip_too_large", name)
			if state != nil && err == nil {
				state.zip = &u.zip
			}
		case "openapi_yaml":
			if openAPISeen {
				return nil, duplicatePart(name)
			}
			openAPISeen = true
			u.openAPI, err = receiveFile(ctx, part, filepath.Join(stage.dir, openAPIName), s.config.MaxOpenAPIBytes, "openapi_too_large", name)
			if state != nil && err == nil {
				state.openAPI = &u.openAPI
			}
		default:
			_, params, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
			if _, hasFilename := params["filename"]; hasFilename {
				return nil, &Error{Code: "unexpected_file_part", Message: "only source_zip and openapi_yaml file parts are accepted"}
			}
			var data []byte
			var field io.Reader = contextReader{ctx, part}
			if strings.EqualFold(part.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
				field = quotedprintable.NewReader(field)
			}
			data, err = io.ReadAll(io.LimitReader(field, maxFieldBytes-fieldBytes+1))
			if err != nil {
				return nil, multipartError(ctx, err)
			}
			fieldBytes += int64(len(data))
			if fieldBytes > maxFieldBytes {
				return nil, limitError("request_too_large", "", "multipart field bytes", maxFieldBytes)
			}
			u.fields[name] = append(u.fields[name], string(data))
		}
		if err != nil {
			return nil, err
		}
	}
	// A multipart epilogue is still part of the HTTP request's byte limit.
	if _, err := io.Copy(io.Discard, contextReader{ctx, r.Body}); err != nil {
		return nil, multipartError(ctx, err)
	}
	if state != nil {
		state.bodyComplete = true
	}
	if !zipSeen {
		return nil, &Error{Code: "source_zip_missing", Message: "source_zip part is required"}
	}
	if !openAPISeen {
		return nil, &Error{Code: "openapi_missing", Message: "openapi_yaml part is required"}
	}
	succeeded = true
	return u, nil
}

func (s *Service) requestLimit() int64 {
	zipLimit, openAPILimit := s.config.MaxZipBytes, s.config.MaxOpenAPIBytes
	if zipLimit > math.MaxInt64-maxFieldBytes-openAPILimit {
		return math.MaxInt64
	}
	return zipLimit + openAPILimit + maxFieldBytes
}

func receiveFile(ctx context.Context, part io.Reader, path string, limit int64, code, name string) (_ original, retErr error) {
	file, err := createPrivate(path)
	if err != nil {
		return original{}, fmt.Errorf("create staged original: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close staged original: %w", closeErr)
		}
	}()
	hash := sha256.New()
	reader := contextReader{ctx, part}
	n, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(reader, limit))
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			return original{}, fmt.Errorf("write staged original: %w", err)
		}
		return original{}, multipartError(ctx, err)
	}
	if n == limit {
		var excess [1]byte
		if _, err := io.ReadFull(reader, excess[:]); err == nil {
			return original{}, limitError(code, "", name+" bytes", limit)
		} else if !errors.Is(err, io.EOF) {
			return original{}, multipartError(ctx, err)
		}
	}
	var received original
	received.size = n
	hash.Sum(received.sha256[:0])
	return received, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func multipartError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var sizeErr *http.MaxBytesError
	if errors.As(err, &sizeErr) {
		return limitError("request_too_large", "", "request bytes", sizeErr.Limit)
	}
	return invalidMultipart()
}

func invalidMultipart() *Error {
	return &Error{Code: "invalid_request", Message: "request must contain a valid multipart/form-data body"}
}

func duplicatePart(name string) *Error {
	return &Error{Code: "duplicate_part", Message: name + " part must be provided only once"}
}
