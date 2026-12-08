// Package webui serves the built console and its client-side routes.
package webui

import (
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/labstack/echo/v4"
)

const indexName = "index.html"

const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; " +
	"object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Register adds GET and HEAD fallbacks after the application's routes.
func Register(e *echo.Echo, root *os.Root) {
	handle := Handler(root)
	fallback := echo.NewRouter(e)
	fallback.Add(http.MethodGet, "/*", handle)
	fallback.Add(http.MethodHead, "/*", handle)

	// A wildcard in the main router could match a known route with the wrong
	// method and swallow its 405. Run the fallback only on unmatched paths.
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			req := c.Request()
			if c.Path() != "" || reservedPath(req.URL.Path) {
				return next(c)
			}
			switch req.Method {
			case http.MethodGet, http.MethodHead:
				fallback.Find(req.Method, echo.GetPath(req), c)
				return c.Handler()(c)
			default:
				return next(c)
			}
		}
	})
}

// Handler serves a file from root or index.html for client-side routing.
func Handler(root *os.Root) echo.HandlerFunc {
	return func(c echo.Context) error {
		req := c.Request()
		headers := c.Response().Header()
		headers.Set("Content-Security-Policy", contentSecurityPolicy)
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("Referrer-Policy", "no-referrer")
		headers.Set("X-Frame-Options", "DENY")
		headers.Set("Cache-Control", "no-cache")

		cleanPath := path.Clean("/" + req.URL.Path)
		if reservedPath(req.URL.Path) || reservedPath(cleanPath) {
			return echo.ErrNotFound
		}

		name := strings.TrimPrefix(cleanPath, "/")
		file, info, err := openRegular(root, name)
		if err != nil {
			name = indexName
			file, info, err = openRegular(root, name)
			if err != nil {
				return echo.ErrNotFound
			}
		}
		defer func() { _ = file.Close() }()

		switch {
		case name == indexName:
			headers.Set("Cache-Control", "no-store")
		case strings.HasPrefix(name, "assets/"):
			headers.Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeContent(c.Response(), req, name, info.ModTime(), file)
		return nil
	}
}

func reservedPath(p string) bool {
	return strings.HasPrefix(p, "/api/") || p == "/healthz"
}

func openRegular(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	localName, err := filepath.Localize(name)
	if err != nil {
		return nil, nil, err
	}
	info, err := root.Stat(localName)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fs.ErrNotExist
	}
	file, err := root.Open(localName)
	if err != nil {
		return nil, nil, err
	}
	return file, info, nil
}
