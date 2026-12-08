package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/semaphore"
	"golang.org/x/time/rate"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/project"
)

// Sender sends one HTTP request to a diagnosis target. Implementations may be
// layered as decorators in front of the Gate's project sender.
type Sender interface {
	Do(ctx context.Context, req *http.Request) (*http.Response, error)
}

// Resolver resolves host names. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc dials one already-checked address ("ip:port").
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ProjectSource loads project settings. *project.Repository and *project.Service satisfy it.
type ProjectSource interface {
	Get(ctx context.Context, id uuid.UUID) (*project.Project, error)
}

// Options are the process-wide sender settings.
type Options struct {
	MaxRetries      int
	MaxRedirects    int
	MaxBodyBytes    int64
	IdleConnTimeout time.Duration
}

// OptionsFromConfig converts the configured sender settings.
func OptionsFromConfig(c config.Sender) Options {
	return Options{
		MaxRetries:      c.MaxRetries,
		MaxRedirects:    c.MaxRedirects,
		MaxBodyBytes:    c.MaxBodyBytes,
		IdleConnTimeout: c.IdleConnTimeout,
	}
}

// DefaultOptions returns the default sender settings (2 retries, 5 redirects,
// 10 MiB bodies, 30s idle connections).
func DefaultOptions() Options {
	return OptionsFromConfig(config.DefaultSender())
}

// Gate is the Scope Gate: the only component that sends active requests to
// diagnosis targets. It is safe for concurrent use.
type Gate struct {
	projects  ProjectSource
	recorder  *audit.Recorder
	db        audit.DBTX
	resolver  Resolver
	dial      DialFunc
	opts      Options
	logger    *slog.Logger
	tlsConfig *tls.Config

	mu     sync.Mutex
	limits map[uuid.UUID]*projectLimits
}

// GateOption customizes a Gate.
type GateOption func(*Gate)

// WithResolver replaces the system resolver.
func WithResolver(r Resolver) GateOption {
	return func(g *Gate) {
		if r != nil {
			g.resolver = r
		}
	}
}

// WithDialFunc replaces the per-address dialer (used by tests). The Gate still
// only passes it addresses that passed the scope checks.
func WithDialFunc(d DialFunc) GateOption {
	return func(g *Gate) { g.dial = d }
}

// WithOptions sets the sender options.
func WithOptions(o Options) GateOption {
	return func(g *Gate) { g.opts = o }
}

// WithLogger sets the logger. The Gate logs only hosts, decisions, reasons, and event IDs.
func WithLogger(l *slog.Logger) GateOption {
	return func(g *Gate) {
		if l != nil {
			g.logger = l
		}
	}
}

// WithTLSConfig sets the TLS client configuration (for example custom root CAs).
func WithTLSConfig(c *tls.Config) GateOption {
	return func(g *Gate) {
		if c != nil {
			g.tlsConfig = c.Clone()
		}
	}
}

// NewGate returns a Gate that loads project settings from projects and
// records scope decisions and exchanges with recorder through db.
func NewGate(projects ProjectSource, recorder *audit.Recorder, db audit.DBTX, opts ...GateOption) *Gate {
	g := &Gate{
		projects:  projects,
		recorder:  recorder,
		db:        db,
		resolver:  net.DefaultResolver,
		opts:      DefaultOptions(),
		logger:    slog.New(slog.DiscardHandler),
		tlsConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		limits:    make(map[uuid.UUID]*projectLimits),
	}
	for _, opt := range opts {
		opt(g)
	}
	return g
}

// projectLimits are shared by every Sender of one project in this process.
type projectLimits struct {
	sem       *semaphore.Weighted
	limiter   *rate.Limiter
	client    *http.Client
	transport *http.Transport
}

// ForProject returns a Sender bound to a snapshot of the project's scope and limits.
func (g *Gate) ForProject(ctx context.Context, projectID uuid.UUID) (Sender, error) {
	p, err := g.projects.Get(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("transport: load project: %w", err)
	}
	scope, err := NewScope(p.AllowedAPIDomains, p.AllowedInternalCIDRs)
	if err != nil {
		return nil, err
	}
	if p.RateLimitRPS <= 0 || p.MaxConcurrency < 1 || p.RequestTimeoutSeconds < 1 {
		return nil, errors.New("transport: project has invalid rate, concurrency, or timeout settings")
	}
	return &projectSender{
		gate:      g,
		projectID: p.ID,
		scope:     scope,
		limits:    g.limitsFor(p),
		timeout:   time.Duration(p.RequestTimeoutSeconds) * time.Second,
	}, nil
}

// Precheck checks rawURL against the project's scope without resolving names,
// sending anything, or recording an audit event.
func (g *Gate) Precheck(ctx context.Context, projectID uuid.UUID, rawURL string) (Decision, error) {
	p, err := g.projects.Get(ctx, projectID)
	if err != nil {
		return Decision{}, fmt.Errorf("transport: load project: %w", err)
	}
	scope, err := NewScope(p.AllowedAPIDomains, p.AllowedInternalCIDRs)
	if err != nil {
		return Decision{}, err
	}
	return Precheck(scope, rawURL), nil
}

// CloseIdleConnections closes idle pooled connections of every project.
func (g *Gate) CloseIdleConnections() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, l := range g.limits {
		l.transport.CloseIdleConnections()
	}
}

func (g *Gate) limitsFor(p *project.Project) *projectLimits {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l, ok := g.limits[p.ID]; ok {
		return l
	}
	tr := &http.Transport{
		Proxy:                 nil, // never use proxy environment variables
		DialContext:           g.dialPinned,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       g.opts.IdleConnTimeout,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // callers receive bodies exactly as sent by the target
		TLSClientConfig:       g.tlsConfig.Clone(),
	}
	l := &projectLimits{
		sem:     semaphore.NewWeighted(int64(p.MaxConcurrency)),
		limiter: rate.NewLimiter(rate.Limit(p.RateLimitRPS), 1),
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		transport: tr,
	}
	g.limits[p.ID] = l
	return l
}

// pinnedSet is the list of checked addresses an attempt may connect to.
type pinnedSet struct {
	addrs    []netip.Addr
	internal []netip.Prefix
	timeout  time.Duration
}

type pinnedKey struct{}

func withPinned(ctx context.Context, ps *pinnedSet) context.Context {
	return context.WithValue(ctx, pinnedKey{}, ps)
}

func pinnedFrom(ctx context.Context) (*pinnedSet, bool) {
	ps, ok := ctx.Value(pinnedKey{}).(*pinnedSet)
	return ps, ok && ps != nil && len(ps.addrs) > 0
}

var errNotPinned = errors.New("transport: connection target was not checked")

// dialError marks a failure to establish a connection (retryable for idempotent methods).
type dialError struct{ err error }

func (e *dialError) Error() string { return "transport: dial failed: " + e.err.Error() }

func (e *dialError) Unwrap() error { return e.err }

// dialPinned ignores the host in address and dials the checked IP addresses in
// order, keeping only the port.
func (g *Gate) dialPinned(ctx context.Context, network, address string) (net.Conn, error) {
	ps, ok := pinnedFrom(ctx)
	if !ok {
		return nil, errNotPinned
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &dialError{err: err}
	}
	var lastErr error
	for _, ip := range ps.addrs {
		target := net.JoinHostPort(ip.String(), port)
		var conn net.Conn
		if g.dial != nil {
			conn, err = g.dial(ctx, network, target)
		} else {
			d := &net.Dialer{Timeout: ps.timeout, KeepAlive: 30 * time.Second, ControlContext: recheckDialTarget}
			conn, err = d.DialContext(ctx, network, target)
		}
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, &dialError{err: lastErr}
}

// recheckDialTarget verifies the socket's destination right before connect():
// it must be one of the pinned addresses and still pass the internal-address rules.
func recheckDialTarget(ctx context.Context, _, address string, _ syscall.RawConn) error {
	ps, ok := pinnedFrom(ctx)
	if !ok {
		return errNotPinned
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errNotPinned
	}
	ip := ap.Addr().WithZone("").Unmap()
	if !slices.Contains(ps.addrs, ip) || !classifyIP(ip, ps.internal).Allowed {
		return errNotPinned
	}
	return nil
}
