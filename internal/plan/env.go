package plan

import (
	"cmp"
	"context"
	"errors"
	"net/textproto"
	"net/url"
	"slices"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

// AuthInfoSource supplies non-secret authentication context metadata and display
// previews within an optional database transaction. *authctx.Service satisfies this.
type AuthInfoSource interface {
	PlanningInfo(ctx context.Context, q authctx.DBTX, projectID uuid.UUID) ([]authctx.PlanningInfo, error)
}

// HeaderDisplay holds a single non-secret credential header preview
// (for example Name="Authorization", Value="Bearer {{auth:userA}}").
type HeaderDisplay struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// EnvBuilder builds a secret-free checks.TargetEnv and credential display map
// from non-secret auth context metadata.
type EnvBuilder struct {
	authSource AuthInfoSource
}

// NewEnvBuilder constructs an EnvBuilder backed by authSource.
func NewEnvBuilder(authSource AuthInfoSource) *EnvBuilder {
	return &EnvBuilder{authSource: authSource}
}

// Build loads non-secret auth context info using q (Tx or Pool) and returns
// both a checks.TargetEnv and a map from auth context name to sorted credential
// header displays.
func (b *EnvBuilder) Build(
	ctx context.Context,
	q authctx.DBTX,
	projectID uuid.UUID,
	baseURL *url.URL,
	m *model.CanonicalModel,
) (*checks.TargetEnv, map[string][]HeaderDisplay, error) {
	if b == nil || b.authSource == nil {
		return nil, nil, errors.New("plan: auth info source is required")
	}
	infos, err := b.authSource.PlanningInfo(ctx, q, projectID)
	if err != nil {
		return nil, nil, err
	}
	return BuildEnvFromPlanningInfo(baseURL, m, infos), BuildDisplaysFromPlanningInfo(infos), nil
}

// BuildEnvFromPlanningInfo assembles a secret-free checks.TargetEnv from
// already-loaded PlanningInfo slices.
func BuildEnvFromPlanningInfo(baseURL *url.URL, m *model.CanonicalModel, infos []authctx.PlanningInfo) *checks.TargetEnv {
	var baseCopy *url.URL
	if baseURL != nil {
		u := *baseURL
		baseCopy = &u
	}
	authContexts := make([]checks.AuthContextInfo, 0, len(infos))
	for _, item := range infos {
		known := make(map[string][]string, len(item.Info.KnownObjectIDs))
		for k, v := range item.Info.KnownObjectIDs {
			known[k] = slices.Clone(v)
		}
		authContexts = append(authContexts, checks.AuthContextInfo{
			Name:              item.Info.Name,
			CredentialHeaders: slices.Clone(item.Info.CredentialHeaders),
			KnownObjectIDs:    known,
		})
	}
	return &checks.TargetEnv{
		BaseURL:      baseCopy,
		Model:        m,
		AuthContexts: authContexts,
	}
}

// BuildDisplaysFromPlanningInfo extracts a name -> sorted []HeaderDisplay map
// from PlanningInfo slices.
func BuildDisplaysFromPlanningInfo(infos []authctx.PlanningInfo) map[string][]HeaderDisplay {
	displays := make(map[string][]HeaderDisplay, len(infos))
	for _, item := range infos {
		hdrs := make([]HeaderDisplay, 0, len(item.Preview))
		for _, p := range item.Preview {
			hdrs = append(hdrs, HeaderDisplay{
				Name:  textproto.CanonicalMIMEHeaderKey(p.Name),
				Value: p.Value,
			})
		}
		slices.SortFunc(hdrs, func(a, b HeaderDisplay) int {
			if c := cmp.Compare(a.Name, b.Name); c != 0 {
				return c
			}
			return cmp.Compare(a.Value, b.Value)
		})
		displays[item.Info.Name] = hdrs
	}
	return displays
}
