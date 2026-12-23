package query

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/myorg/backend/pkg/domain"
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Params is the validated union of query parameters. Route handlers reject
// unknown keys before parsing, and route methods validate route-specific
// enums and required parameters.
type Params struct {
	Namespaces []string
	Kinds      []string
	Revision   string
	Severity   []domain.Severity
	Fixable    string
	InUse      string
	Search     string
	ImageID    string
	WorkloadID string
	AdvisoryID string
	PackageID  string
	Limit      int
	Offset     int
	Sort       string
	Order      string
	GroupBy    string
	Status     string
	Framework  string
	ControlID  string
	ResourceID string
	Domain     string
	Field      string

	ctx context.Context
}

// WithContext attaches the request trace/context used by the query engine.
func (p *Params) WithContext(ctx context.Context) *Params {
	if p != nil {
		p.ctx = ctx
	}
	return p
}

func (p *Params) context() context.Context {
	if p != nil && p.ctx != nil {
		return p.ctx
	}
	return context.Background()
}

// ParseValues parses and validates query parameters against the allowed set
// for a route. Unknown keys and ambiguous duplicates fail closed.
func ParseValues(values url.Values, allowed map[string]bool) (*Params, *Error) {
	for key := range values {
		if !allowed[key] {
			return nil, ErrInvalidRequest("Unrecognized query parameter.")
		}
		for _, v := range values[key] {
			if strings.ContainsAny(v, "\x00\r\n") {
				return nil, ErrInvalidFilter("Query parameter contains unsupported characters.")
			}
		}
	}
	p := &Params{Limit: 50, Offset: 0}
	scalar := func(key string) (string, bool, *Error) {
		vs, ok := values[key]
		if !ok {
			return "", false, nil
		}
		if len(vs) != 1 {
			return "", false, ErrInvalidRequest("Ambiguous duplicate single-valued query parameter.")
		}
		return vs[0], true, nil
	}
	parseList := func(key string, max int) ([]string, *Error) {
		vs, ok := values[key]
		if !ok {
			return nil, nil
		}
		if len(vs) > max {
			return nil, ErrInvalidRequest("Too many values for a repeated query parameter.")
		}
		seen := map[string]bool{}
		out := make([]string, 0, len(vs))
		for _, v := range vs {
			if len(v) == 0 || len(v) > 256 || strings.TrimSpace(v) == "" {
				return nil, ErrInvalidFilter("Query filter value is empty or too long.")
			}
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		sort.Strings(out)
		return out, nil
	}
	if v, ok := values["namespace"]; ok && len(v) > 50 {
		return nil, ErrInvalidRequest("Too many namespace values.")
	}
	if v, ok := values["kind"]; ok && len(v) > 50 {
		return nil, ErrInvalidRequest("Too many kind values.")
	}
	ns, err := parseList("namespace", 50)
	if err != nil {
		return nil, err
	}
	kinds, err := parseList("kind", 50)
	if err != nil {
		return nil, err
	}
	p.Namespaces, p.Kinds = ns, kinds
	if v, ok := values["severity"]; ok {
		if len(v) > 6 {
			return nil, ErrInvalidRequest("Too many severity values.")
		}
		out := make([]domain.Severity, 0, len(v))
		seen := map[domain.Severity]bool{}
		for _, raw := range v {
			sev, valid := exactSeverity(raw)
			if !valid {
				return nil, ErrInvalidFilter("Unsupported severity value.")
			}
			if !seen[sev] {
				seen[sev] = true
				out = append(out, sev)
			}
		}
		p.Severity = out
	}
	if raw, ok, err := scalar("revision"); err != nil {
		return nil, err
	} else if ok {
		if len(raw) == 0 || len(raw) > 160 || !tokenPattern.MatchString(raw) {
			return nil, ErrInvalidFilter("Invalid revision token.")
		}
		p.Revision = raw
	}
	for _, item := range []struct {
		key string
		dst *string
	}{
		{"fixable", &p.Fixable}, {"inUse", &p.InUse},
	} {
		raw, ok, err := scalar(item.key)
		if err != nil {
			return nil, err
		}
		if ok {
			switch raw {
			case "true", "false", "unknown":
				*item.dst = raw
			default:
				return nil, ErrInvalidFilter("Unsupported tri-state filter value.")
			}
		}
	}
	if raw, ok, err := scalar("search"); err != nil {
		return nil, err
	} else if ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || utf8.RuneCountInString(trimmed) > 128 {
			return nil, ErrInvalidFilter("Search text must contain 1 to 128 characters.")
		}
		p.Search = trimmed
	}
	for _, item := range []struct {
		key string
		dst *string
	}{
		{"imageId", &p.ImageID}, {"workloadId", &p.WorkloadID},
		{"advisoryId", &p.AdvisoryID}, {"packageId", &p.PackageID},
		{"controlId", &p.ControlID}, {"resourceId", &p.ResourceID},
	} {
		raw, ok, err := scalar(item.key)
		if err != nil {
			return nil, err
		}
		if ok {
			if !domain.ValidID(raw) {
				return nil, ErrInvalidFilter("Invalid identifier filter value.")
			}
			*item.dst = raw
		}
	}
	if raw, ok, err := scalar("limit"); err != nil {
		return nil, err
	} else if ok {
		n, convErr := strconv.Atoi(raw)
		if convErr != nil || n < 1 || n > 200 {
			return nil, ErrInvalidFilter("Limit must be an integer between 1 and 200.")
		}
		p.Limit = n
	}
	if raw, ok, err := scalar("offset"); err != nil {
		return nil, err
	} else if ok {
		n, convErr := strconv.Atoi(raw)
		if convErr != nil || n < 0 || n > 1000000 {
			return nil, ErrInvalidFilter("Offset must be an integer between 0 and 1000000.")
		}
		p.Offset = n
	}
	for _, item := range []struct {
		key string
		dst *string
		max int
	}{
		{"sort", &p.Sort, 64}, {"order", &p.Order, 8}, {"groupBy", &p.GroupBy, 32},
		{"status", &p.Status, 64}, {"framework", &p.Framework, 160},
		{"domain", &p.Domain, 32}, {"field", &p.Field, 32},
	} {
		raw, ok, err := scalar(item.key)
		if err != nil {
			return nil, err
		}
		if ok {
			if len(raw) == 0 || len(raw) > item.max {
				return nil, ErrInvalidFilter("Invalid query parameter value.")
			}
			*item.dst = raw
		}
	}
	if p.Order != "" && p.Order != "asc" && p.Order != "desc" {
		return nil, ErrInvalidFilter("Order must be asc or desc.")
	}
	return p, nil
}

func exactSeverity(raw string) (domain.Severity, bool) {
	for _, s := range domain.SeverityOrder {
		if string(s) == raw {
			return s, true
		}
	}
	return "", false
}

func (p *Params) inventory() Inventory {
	return Inventory{Namespaces: append([]string(nil), p.Namespaces...), Kinds: append([]string(nil), p.Kinds...)}
}

// Inventory is the authorized inventory selector.
type Inventory struct {
	Namespaces []string
	Kinds      []string
}

func (inv Inventory) hasNamespace(ns string) bool {
	if len(inv.Namespaces) == 0 {
		return true
	}
	for _, v := range inv.Namespaces {
		if v == ns {
			return true
		}
	}
	return false
}

func (inv Inventory) hasKind(kind string) bool {
	if len(inv.Kinds) == 0 {
		return true
	}
	norm := domain.NormalizeKind(kind)
	for _, v := range inv.Kinds {
		if v == kind || domain.NormalizeKind(v) == norm {
			return true
		}
	}
	return false
}
