package intake

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
)

type requestKey struct{}

type requestState struct {
	writer       http.ResponseWriter
	zip, openAPI *original
	entries      int
	bodyComplete bool
}

func requestStateFrom(ctx context.Context) *requestState {
	state, _ := ctx.Value(requestKey{}).(*requestState)
	return state
}

// BindRequest records intake metrics for an authenticated project creation and
// adapts its errors to the API response without disclosing uploaded data.
func (s *Service) BindRequest(w http.ResponseWriter, request *http.Request) (*http.Request, func(error) error) {
	state := &requestState{writer: w}
	ctx := context.WithValue(request.Context(), requestKey{}, state)
	operatorID, _ := auth.OperatorID(ctx)
	start := time.Now()
	return request.WithContext(ctx), func(err error) error {
		code := "created"
		var inputErr *Error
		var apiErr *apierr.Error
		switch {
		case errors.As(err, &inputErr):
			code = inputErr.Code
			err = apierr.New(http.StatusUnprocessableEntity, code, inputErr.Message)
		case errors.As(err, &apiErr):
			code = apiErr.Code
		case err != nil:
			code = apierr.CodeInternalError
			err = apierr.Internal()
		}
		if err != nil && !state.bodyComplete && request.ProtoMajor == 1 {
			// End the response without draining a rejected or interrupted upload.
			w.Header().Set("Connection", "close")
			_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		}
		attrs := []slog.Attr{
			slog.String("operator_id", operatorID), slog.String("result_code", code),
			slog.Int("entry_count", state.entries), slog.Duration("duration", time.Since(start)),
		}
		if state.zip != nil {
			attrs = append(attrs, slog.Int64("source_zip_bytes", state.zip.size), slog.String("source_zip_sha256", hex.EncodeToString(state.zip.sha256[:])))
		}
		if state.openAPI != nil {
			attrs = append(attrs, slog.Int64("openapi_bytes", state.openAPI.size), slog.String("openapi_sha256", hex.EncodeToString(state.openAPI.sha256[:])))
		}
		if inputErr != nil {
			if inputErr.Entry != "" {
				attrs = append(attrs, slog.String("entry", inputErr.Entry))
			}
			if inputErr.Limit != "" {
				attrs = append(attrs, slog.String("limit", inputErr.Limit))
			}
		}
		s.logger.LogAttrs(ctx, slog.LevelInfo, "source_intake", attrs...)
		return err
	}
}
