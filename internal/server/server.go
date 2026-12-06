package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
)

const (
	apiV1Prefix           = "/api/v1"
	requestIDHeader       = "X-Request-ID"
	unauthorizedErrorText = "authentication required"
)

type requestIDContextKey struct{}

// Pinger checks database reachability for /healthz.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Deps configures the HTTP server created by New.
type Deps struct {
	Logger         *slog.Logger
	Auth           *auth.Authenticator
	DB             Pinger
	RegisterRoutes []func(g *echo.Group)
}

// RequestID retrieves the request ID from ctx, if present.
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return id
}

// New constructs and wires the Echo HTTP server with middlewares, error handler,
// /healthz, and all /api/v1 routes.
func New(deps Deps) *echo.Echo {
	logger := deps.Logger
	if logger == nil {
		logger = NewLogger(nil, slog.LevelInfo)
	}

	e := echo.New()
	e.HideBanner = true
	e.HidePort = true
	e.HTTPErrorHandler = newErrorHandler(logger)

	// Pre middlewares run before router matching so /api/v1 authentication is
	// always evaluated prior to routing, validation, or resource lookup.
	e.Pre(
		requestIDMiddleware(),
		requestLogMiddleware(logger),
		recoverMiddleware(logger),
		authPreMiddleware(deps.Auth),
	)

	e.GET("/healthz", healthzHandler(deps.DB))

	v1 := e.Group(apiV1Prefix)
	for _, register := range deps.RegisterRoutes {
		if register != nil {
			register(v1)
		}
	}

	return e
}

func newErrorHandler(logger *slog.Logger) echo.HTTPErrorHandler {
	return func(err error, c echo.Context) {
		if err == nil || c.Response().Committed {
			return
		}

		var ae *apierr.Error
		if errors.As(err, &ae) {
			writeAPIError(c, ae)
			return
		}

		var he *echo.HTTPError
		if errors.As(err, &he) {
			switch he.Code {
			case http.StatusNotFound:
				writeAPIError(c, apierr.NotFound("resource not found"))
				return
			case http.StatusMethodNotAllowed:
				writeAPIError(c, apierr.MethodNotAllowed("method not allowed"))
				return
			case http.StatusRequestEntityTooLarge:
				writeAPIError(c, apierr.InvalidRequest("request entity too large"))
				return
			}
		}

		logger.Error("unhandled request error",
			"request_id", RequestID(c.Request().Context()),
			"method", c.Request().Method,
			"path", c.Request().URL.Path,
			"error", err,
		)
		writeAPIError(c, apierr.Internal())
	}
}

func writeAPIError(c echo.Context, ae *apierr.Error) {
	status := ae.Status
	if status == 0 {
		status = http.StatusInternalServerError
	}
	if c.Request().Method == http.MethodHead {
		_ = c.NoContent(status)
		return
	}
	_ = c.JSON(status, apierr.Response{Error: ae})
}

func requestIDMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			reqID := uuid.NewString()
			c.Response().Header().Set(requestIDHeader, reqID)
			ctx := context.WithValue(c.Request().Context(), requestIDContextKey{}, reqID)
			c.SetRequest(c.Request().WithContext(ctx))
			return next(c)
		}
	}
}

func requestLogMiddleware(logger *slog.Logger) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			start := time.Now()
			err := next(c)
			if err != nil {
				c.Error(err)
			}

			req := c.Request()
			operatorID, _ := auth.OperatorID(req.Context())
			// Intentionally log only method, path (without query), status, duration,
			// request_id, and operator_id. Never log headers or query strings.
			logger.Info("http_request",
				"method", req.Method,
				"path", req.URL.Path,
				"status", c.Response().Status,
				"duration_ms", time.Since(start).Milliseconds(),
				"request_id", RequestID(req.Context()),
				"operator_id", operatorID,
			)
			return nil
		}
	}
}

func recoverMiddleware(logger *slog.Logger) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) (retErr error) {
			defer func() {
				if r := recover(); r != nil {
					logger.Error("panic recovered",
						"request_id", RequestID(c.Request().Context()),
						"method", c.Request().Method,
						"path", c.Request().URL.Path,
						"panic", r,
						"stack", string(debug.Stack()),
					)
					c.Error(apierr.Internal())
					retErr = nil
				}
			}()
			return next(c)
		}
	}
}

func authPreMiddleware(authenticator *auth.Authenticator) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			p := c.Request().URL.Path
			if !isAPIV1Path(p) {
				return next(c)
			}

			if authenticator == nil {
				return writeUnauthorized(c)
			}

			token, ok := auth.ParseBearerHeader(c.Request().Header.Get("Authorization"))
			if !ok {
				return writeUnauthorized(c)
			}

			operatorID, valid := authenticator.Verify(token)
			if !valid {
				return writeUnauthorized(c)
			}

			ctx := auth.WithOperator(c.Request().Context(), operatorID)
			c.SetRequest(c.Request().WithContext(ctx))
			return next(c)
		}
	}
}

func isAPIV1Path(p string) bool {
	return p == apiV1Prefix || strings.HasPrefix(p, apiV1Prefix+"/")
}

func writeUnauthorized(c echo.Context) error {
	if req := c.Request(); req.Method == http.MethodPost && req.URL.Path == apiV1Prefix+"/projects" && req.ProtoMajor == 1 {
		// The HTTP server should send the 401 without draining an upload.
		c.Response().Header().Set("Connection", "close")
		_ = http.NewResponseController(c.Response().Writer).SetReadDeadline(time.Now())
	}
	c.Response().Header().Set("WWW-Authenticate", "Bearer")
	writeAPIError(c, apierr.Unauthorized(unauthorizedErrorText))
	return nil
}

func healthzHandler(db Pinger) echo.HandlerFunc {
	return func(c echo.Context) error {
		if db == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Second)
		defer cancel()
		if err := db.Ping(ctx); err != nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		}
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	}
}
