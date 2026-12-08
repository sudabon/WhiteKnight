package project

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/apierr"
)

const (
	defaultMultipartMaxBytes = MaxMetadataBytes + 16*1024
)

// Intake handles multipart upload streaming, validation/extraction, and transactional
// commitment for POST /projects. Subsequent capabilities (e.g. source-intake) provide
// their own Intake implementation and register it during server wiring.
type Intake interface {
	Receive(ctx context.Context, r *http.Request) (Upload, error)
	Prepare(ctx context.Context, u Upload) (Staged, error)
}

// Upload represents streamed multipart fields and any staged temporary files prior to Prepare.
type Upload interface {
	Fields() map[string][]string
	Discard()
}

// Staged represents prepared artifacts ready to commit inside the project creation transaction.
type Staged interface {
	Commit(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) error
	Abort(ctx context.Context)
	Finalize()
}

// MetadataOnlyIntake is the default Intake used when no source-intake implementation
// is configured. It reads only non-file fields (specifically metadata up to 64 KiB)
// and rejects file upload parts.
type MetadataOnlyIntake struct{}

// Receive streams multipart/form-data parts without buffering to OS temp files.
func (MetadataOnlyIntake) Receive(_ context.Context, r *http.Request) (Upload, error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" {
		return nil, apierr.InvalidRequest(
			"request must use multipart/form-data",
			apierr.Detail{Field: "content_type", Reason: "must be multipart/form-data"},
		)
	}

	mr, err := r.MultipartReader()
	if err != nil {
		return nil, apierr.InvalidRequest(
			"invalid multipart/form-data body",
			apierr.Detail{Field: "body", Reason: "must be valid multipart/form-data"},
		)
	}

	fields := make(map[string][]string)
	var totalRead int64

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, apierr.InvalidRequest(
				"invalid multipart/form-data body",
				apierr.Detail{Field: "body", Reason: "failed to read multipart part"},
			)
		}

		formName := part.FormName()
		if part.FileName() != "" {
			_ = part.Close()
			return nil, apierr.InvalidRequest(
				"file uploads are not accepted",
				apierr.Detail{Field: formName, Reason: "file parts are not supported"},
			)
		}

		data, readErr := io.ReadAll(io.LimitReader(part, MaxMetadataBytes+1))
		_ = part.Close()
		if readErr != nil {
			return nil, apierr.InvalidRequest(
				"invalid multipart/form-data body",
				apierr.Detail{Field: formName, Reason: "failed to read part"},
			)
		}

		if len(data) > MaxMetadataBytes {
			return nil, apierr.InvalidRequest(
				"invalid project metadata",
				apierr.Detail{Field: formName, Reason: fmt.Sprintf("must not exceed %d bytes", MaxMetadataBytes)},
			)
		}

		totalRead += int64(len(data))
		if totalRead > defaultMultipartMaxBytes {
			return nil, apierr.InvalidRequest(
				"request entity too large",
				apierr.Detail{Field: "body", Reason: "request body exceeds maximum allowed size"},
			)
		}

		fields[formName] = append(fields[formName], string(data))
	}

	return &memoryUpload{fields: fields}, nil
}

// Prepare returns a no-op Staged handle for metadata-only requests.
func (MetadataOnlyIntake) Prepare(_ context.Context, _ Upload) (Staged, error) {
	return noopStaged{}, nil
}

type memoryUpload struct {
	fields map[string][]string
}

func (u *memoryUpload) Fields() map[string][]string { return u.fields }
func (u *memoryUpload) Discard()                    {}

type noopStaged struct{}

func (noopStaged) Commit(_ context.Context, _ pgx.Tx, _ uuid.UUID) error { return nil }
func (noopStaged) Abort(_ context.Context)                               {}
func (noopStaged) Finalize()                                             {}
