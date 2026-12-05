// Package normalize converts an OpenAPI 3.0/3.1 document into the canonical
// model shared by static analysis, checks, verification planning and reports.
//
// The normalizer reads only the bytes it is given. It has no code path that
// opens files or network connections: external $ref targets, server URLs and
// OpenID Connect discovery URLs are kept as values and never fetched. Input is
// processed within configurable resource limits, and identical input produces
// identical output apart from optional LLM estimates.
package normalize

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
)

// Version identifies the normalization behavior. Raise it whenever the output
// for the same input changes.
const Version = "1.0.0"

// Limits are the resource limits of the normalizer; zero fields take the defaults.
type Limits = config.Normalize

// DefaultLimits returns the default limits.
func DefaultLimits() Limits {
	return config.DefaultNormalize()
}

// Normalizer converts OpenAPI documents into canonical models. The zero value
// uses the default limits and no LLM.
type Normalizer struct {
	// Limits bounds the resources spent on one document.
	Limits Limits
	// LLM, when set and available, estimates the authorization requirement of
	// endpoints whose document states none.
	LLM AuthLLM
	// Version overrides the recorded normalizer version; empty means Version.
	Version string

	// parse replaces the YAML parser in tests.
	parse func(context.Context, []byte) (*yaml.Node, error)
}

// errTimeLimit is the cause of the processing time limit.
var errTimeLimit = errors.New("normalization time limit")

// Normalize converts doc, the original OpenAPI document of the project, into
// a canonical model. On failure it returns no model: errors caused by the
// document are *Error values (see IsInputError); cancellation by ctx returns
// an error wrapping ctx.Err().
func (n *Normalizer) Normalize(ctx context.Context, projectID string, doc []byte) (*model.CanonicalModel, error) {
	lim := n.limits()
	if int64(len(doc)) > lim.MaxDocumentBytes {
		return nil, newError(CodeLimitExceeded, "", "the document is %d bytes, more than the limit of %d", len(doc), lim.MaxDocumentBytes)
	}
	if err := ctx.Err(); err != nil {
		return nil, interrupted(err)
	}
	m, err := n.deterministic(ctx, lim, doc)
	if err != nil {
		return nil, err
	}
	if err := n.inferAuth(ctx, projectID, lim, m); err != nil {
		return nil, err
	}
	return m, nil
}

// deterministic runs every stage but the LLM inference under the time limit.
func (n *Normalizer) deterministic(ctx context.Context, lim Limits, doc []byte) (*model.CanonicalModel, error) {
	tctx, cancel := context.WithTimeoutCause(ctx, lim.Timeout, errTimeLimit)
	defer cancel()
	m, err := n.build(tctx, lim, doc)
	if err == nil {
		return m, nil
	}
	if inputErr, ok := errors.AsType[*Error](err); ok {
		return nil, inputErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, interrupted(ctxErr)
	}
	if errors.Is(context.Cause(tctx), errTimeLimit) {
		return nil, newError(CodeLimitExceeded, "", "normalization exceeded the time limit of %s", lim.Timeout)
	}
	return nil, fmt.Errorf("normalize: %w", err)
}

func interrupted(err error) error {
	return fmt.Errorf("normalize: interrupted: %w", err)
}

func (n *Normalizer) limits() Limits {
	lim, def := n.Limits, DefaultLimits()
	if lim.MaxDocumentBytes <= 0 {
		lim.MaxDocumentBytes = def.MaxDocumentBytes
	}
	if lim.MaxDepth <= 0 {
		lim.MaxDepth = def.MaxDepth
	}
	if lim.MaxNodes <= 0 {
		lim.MaxNodes = def.MaxNodes
	}
	if lim.MaxEndpoints <= 0 {
		lim.MaxEndpoints = def.MaxEndpoints
	}
	if lim.Timeout <= 0 {
		lim.Timeout = def.Timeout
	}
	if lim.MaxRefChain <= 0 {
		lim.MaxRefChain = def.MaxRefChain
	}
	if lim.MaxAllOfDepth <= 0 {
		lim.MaxAllOfDepth = def.MaxAllOfDepth
	}
	if lim.MaxLLMTargets <= 0 {
		lim.MaxLLMTargets = def.MaxLLMTargets
	}
	if lim.LLMBatchSize <= 0 {
		lim.LLMBatchSize = def.LLMBatchSize
	}
	return lim
}

func (n *Normalizer) build(ctx context.Context, lim Limits, doc []byte) (*model.CanonicalModel, error) {
	parse := n.parse
	if parse == nil {
		parse = parseDocument
	}
	y, err := parse(ctx, doc)
	if err != nil {
		return nil, err
	}
	bud := newBudget(ctx, lim.MaxNodes)
	root, err := walk(y, bud, lim.MaxDepth)
	if err != nil {
		return nil, err
	}
	if !root.isMapping() {
		return nil, newError(CodeInvalidStructure, "#", "the document root must be a mapping")
	}
	version, err := checkVersion(root)
	if err != nil {
		return nil, err
	}
	b := newBuilder(lim, root, bud)
	if err := b.run(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(doc)
	b.model.SpecVersion = version
	b.model.SourceSHA256 = hex.EncodeToString(sum[:])
	b.model.NormalizerVersion = n.Version
	if b.model.NormalizerVersion == "" {
		b.model.NormalizerVersion = Version
	}
	return b.model, nil
}

// builder builds the model from the parsed document.
type builder struct {
	lim    Limits
	root   *node
	budget *budget
	model  *model.CanonicalModel
	// building holds the schema keys being normalized; merging the schema
	// nodes being merged into an allOf.
	building    map[string]bool
	merging     map[*node]bool
	schemeNames map[string]bool
	// opPtrs holds the operation pointer of each endpoint.
	opPtrs []string
}

func newBuilder(lim Limits, root *node, bud *budget) *builder {
	return &builder{
		lim:    lim,
		root:   root,
		budget: bud,
		model: &model.CanonicalModel{
			Endpoints:   []model.Endpoint{},
			AuthSchemes: []model.AuthScheme{},
			Objects:     []model.ObjectType{},
			DataFlows:   []model.DataFlow{},
			Servers:     []model.Server{},
			Schemas:     map[string]*model.Schema{},
			Warnings:    []model.Warning{},
		},
		building:    make(map[string]bool),
		merging:     make(map[*node]bool),
		schemeNames: make(map[string]bool),
	}
}

func (b *builder) warn(code, location, format string, args ...any) {
	b.model.Warnings = append(b.model.Warnings, model.Warning{Code: code, Message: fmt.Sprintf(format, args...), Location: location})
}

// run builds servers, security schemes, schemas, endpoints and objects.
func (b *builder) run() error {
	components := b.root.field("components")
	if components != nil && !components.isMapping() {
		return newError(CodeInvalidStructure, "#/components", "components must be a mapping")
	}
	if servers := b.servers(b.root.get("servers"), model.ServerLevelRoot); servers != nil {
		b.model.Servers = servers
	}
	b.model.AuthSchemes = b.authSchemes(components)
	for _, s := range b.model.AuthSchemes {
		b.schemeNames[s.Name] = true
	}
	if err := b.componentSchemas(components); err != nil {
		return err
	}
	var rootReq *model.AuthRequirement
	if sec := b.root.field("security"); sec != nil {
		req, err := b.securityRequirement(sec, "#/security", model.AuthOriginRoot)
		if err != nil {
			return err
		}
		rootReq = &req
	}
	if err := b.endpoints(rootReq); err != nil {
		return err
	}
	b.inferObjects()
	b.model.Warnings = sortWarnings(b.model.Warnings)
	return nil
}
