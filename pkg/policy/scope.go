package policy

import (
	"errors"
	"sort"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrInvalidConfig   = errors.New("invalid_config")
)

// Scope is a typed, immutable authorization projection for one request.
type Scope struct {
	ProfileID        string
	ClusterID        string
	PolicyGeneration string
	Role             string
	Namespaces       []string
	namespaceSet     map[string]bool
	ClusterScoped    bool
	Operate          bool
	Unrestricted     bool
	RequestedLimited bool
}

func (s *Scope) HasNamespace(ns string) bool {
	if s == nil {
		return false
	}
	return s.namespaceSet[ns]
}

func (s *Scope) NamespaceCount() int {
	if s == nil {
		return 0
	}
	return len(s.Namespaces)
}

// TargetAllowed applies target namespace and cluster-scope eligibility.
func (s *Scope) TargetAllowed(namespace string, clusterScoped bool) bool {
	if s == nil {
		return false
	}
	if clusterScoped {
		return s.ClusterScoped
	}
	return s.namespaceSet[namespace]
}

// ResolveScope computes effectiveNamespaces = ceiling ∩ granted ∩ requested.
// An empty requested set uses the full authorized set. Any requested namespace
// outside the effective grant fails generically.
func (p *Profile) ResolveScope(role string, requested []string, needsOperate bool) (*Scope, error) {
	if role == "" {
		return nil, ErrForbidden
	}
	var binding *Binding
	for i := range p.Bindings {
		if p.Bindings[i].Role == role {
			binding = &p.Bindings[i]
			break
		}
	}
	if binding == nil {
		return nil, ErrForbidden
	}
	if needsOperate && !binding.Operate {
		return nil, ErrForbidden
	}
	ceiling := map[string]bool{}
	for _, ns := range p.NamespaceCeiling {
		ceiling[ns] = true
	}
	granted := map[string]bool{}
	for _, ns := range binding.Namespaces {
		if ceiling[ns] {
			granted[ns] = true
		}
	}
	if len(granted) == 0 {
		return nil, ErrForbidden
	}
	effective := map[string]bool{}
	if len(requested) == 0 {
		for ns := range granted {
			effective[ns] = true
		}
	} else {
		for _, ns := range requested {
			if !granted[ns] {
				return nil, ErrForbidden
			}
			effective[ns] = true
		}
	}
	names := make([]string, 0, len(effective))
	for ns := range effective {
		names = append(names, ns)
	}
	sort.Strings(names)
	return &Scope{
		ProfileID:        p.ProfileID,
		ClusterID:        p.ClusterID,
		PolicyGeneration: p.PolicyGeneration,
		Role:             role,
		Namespaces:       names,
		namespaceSet:     effective,
		ClusterScoped:    binding.ClusterScoped,
		Operate:          binding.Operate,
		Unrestricted:     binding.Unrestricted,
		RequestedLimited: len(requested) > 0,
	}, nil
}
