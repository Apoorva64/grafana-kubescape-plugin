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
	AllNamespaces    bool
	ClusterScoped    bool
	Operate          bool
	Unrestricted     bool
	RequestedLimited bool
}

func (s *Scope) HasNamespace(ns string) bool {
	if s == nil || ns == "" {
		return false
	}
	if s.AllNamespaces {
		return true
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
	if namespace == "" {
		return false
	}
	if s.AllNamespaces {
		return true
	}
	return s.namespaceSet[namespace]
}

// ScopeDenialReason returns a fixed, safe reason code for a denied scope
// resolution. It is used only for protected audit diagnostics.
func (p *Profile) ScopeDenialReason(role string, requested []string, needsOperate bool) string {
	_, reason, _ := p.resolveScope(role, requested, needsOperate)
	return reason
}

// ResolveScope computes effectiveNamespaces = ceiling ∩ granted ∩ requested.
// An empty requested set uses the full authorized set. Any requested namespace
// outside the effective grant fails generically.
func (p *Profile) ResolveScope(role string, requested []string, needsOperate bool) (*Scope, error) {
	scope, _, err := p.resolveScope(role, requested, needsOperate)
	return scope, err
}

func (p *Profile) resolveScope(role string, requested []string, needsOperate bool) (*Scope, string, error) {
	if role == "" {
		return nil, "missing_role", ErrForbidden
	}
	var binding *Binding
	for i := range p.Bindings {
		if p.Bindings[i].Role == role {
			binding = &p.Bindings[i]
			break
		}
	}
	if binding == nil {
		return nil, "role_not_bound", ErrForbidden
	}
	if needsOperate && !binding.Operate {
		return nil, "operate_not_granted", ErrForbidden
	}
	ceiling := map[string]bool{}
	for _, ns := range p.NamespaceCeiling {
		if ns != AllNamespaces {
			ceiling[ns] = true
		}
	}
	ceilingAll := p.CeilingAllowsAllNamespaces()
	bindingAll := false
	for _, ns := range binding.Namespaces {
		if ns == AllNamespaces {
			bindingAll = true
			break
		}
	}
	granted := map[string]bool{}
	if bindingAll {
		if !ceilingAll {
			for ns := range ceiling {
				granted[ns] = true
			}
		}
	} else {
		for _, ns := range binding.Namespaces {
			if ceilingAll || ceiling[ns] {
				granted[ns] = true
			}
		}
	}
	if !bindingAll && len(granted) == 0 {
		return nil, "no_granted_namespaces", ErrForbidden
	}
	effective := map[string]bool{}
	allNamespaces := false
	if len(requested) == 0 {
		if bindingAll && ceilingAll {
			allNamespaces = true
		} else {
			for ns := range granted {
				effective[ns] = true
			}
		}
	} else {
		for _, ns := range requested {
			if !p.NamespaceCeilingAllows(ns) {
				return nil, "requested_namespace_outside_ceiling", ErrForbidden
			}
			if !bindingAll && !granted[ns] {
				return nil, "requested_namespace_not_granted", ErrForbidden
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
		AllNamespaces:    allNamespaces,
		ClusterScoped:    binding.ClusterScoped,
		Operate:          binding.Operate,
		Unrestricted:     binding.Unrestricted,
		RequestedLimited: len(requested) > 0,
	}, "", nil
}
