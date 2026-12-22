package query

import (
	"sort"
	"strings"

	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/policy"
)

// Filters implements GET /filters.
func (e *Engine) Filters(scope *policy.Scope, p *Params) (*dto.ChoicePage, *Error) {
	if p.Domain == "" {
		return nil, ErrInvalidRequest("domain is required.")
	}
	if p.Field == "" {
		return nil, ErrInvalidRequest("field is required.")
	}
	switch p.Domain {
	case dto.DomainVulnerabilities, dto.DomainCompliance:
	default:
		return nil, ErrInvalidFilter("Unsupported domain value.")
	}
	switch p.Field {
	case "namespace", "kind", "severity", "status", "framework":
	default:
		return nil, ErrInvalidFilter("Unsupported filter field.")
	}
	sortKey, err := resolveSort(p.Sort, "label", map[string]bool{"label": true})
	if err != nil {
		return nil, err
	}
	_ = sortKey
	order := p.Order
	if order == "" {
		order = "asc"
	}
	desc := order == "desc"

	var choices []dto.Choice
	var meta dto.Meta
	if p.Domain == dto.DomainVulnerabilities {
		b, err := e.loadVulnBaseChecked(scope, p)
		if err != nil {
			return nil, err
		}
		meta = e.vulnMeta(b)
		choices = e.vulnerabilityChoices(b, p.Field)
	} else {
		b, err := e.loadComplianceBaseChecked(scope, p)
		if err != nil {
			return nil, err
		}
		meta = e.complianceMeta(b)
		choices = e.complianceChoices(b, p.Field)
	}
	search := caseFold(p.Search)
	if search != "" {
		filtered := make([]dto.Choice, 0, len(choices))
		for _, c := range choices {
			if strings.Contains(strings.ToLower(c.Value), search) || strings.Contains(strings.ToLower(c.Label), search) {
				filtered = append(filtered, c)
			}
		}
		choices = filtered
	}
	sort.SliceStable(choices, func(i, j int) bool {
		c := compareStrings(caseFold(choices[i].Label), caseFold(choices[j].Label))
		if c == 0 {
			c = compareStrings(choices[i].Value, choices[j].Value)
		}
		if desc {
			c = -c
		}
		return c < 0
	})
	items, total := pageBounds(choices, p.Limit, p.Offset)
	if items == nil {
		items = []dto.Choice{}
	}
	return &dto.ChoicePage{Meta: meta, Total: total, Limit: p.Limit, Offset: p.Offset, Items: items}, nil
}

func (e *Engine) vulnerabilityChoices(b *vulnBase, field string) []dto.Choice {
	switch field {
	case "namespace":
		seen := map[string]bool{}
		for _, om := range b.observations {
			if om.obs.Target.ClusterScoped || om.obs.Target.Namespace == "" {
				continue
			}
			seen[om.obs.Target.Namespace] = true
		}
		return choicesFromSet(seen, false)
	case "kind":
		seen := map[string]bool{}
		for _, om := range b.observations {
			if om.obs.Target.Kind != "" {
				seen[om.obs.Target.Kind] = true
			}
		}
		return choicesFromSet(seen, false)
	case "severity":
		out := make([]dto.Choice, 0, len(domain.SeverityOrder))
		for _, s := range domain.SeverityOrder {
			out = append(out, dto.Choice{Value: string(s), Label: string(s)})
		}
		return out
	case "status":
		seen := map[string]bool{}
		for _, om := range b.observations {
			seen[string(om.obs.Outcome)] = true
		}
		if b.scope.Unrestricted && len(b.snap.Data.OrphanReports) > 0 {
			seen["orphaned"] = true
		}
		return choicesFromSet(seen, false)
	case "framework":
		return []dto.Choice{}
	default:
		return []dto.Choice{}
	}
}

func (e *Engine) complianceChoices(b *complianceBase, field string) []dto.Choice {
	switch field {
	case "namespace":
		seen := map[string]bool{}
		for _, rid := range b.resOrder {
			t := b.resources[rid]
			if t.ClusterScoped || t.Namespace == "" {
				continue
			}
			seen[t.Namespace] = true
		}
		return choicesFromSet(seen, false)
	case "kind":
		seen := map[string]bool{}
		for _, rid := range b.resOrder {
			if t := b.resources[rid]; t.Kind != "" {
				seen[t.Kind] = true
			}
		}
		return choicesFromSet(seen, false)
	case "severity":
		out := make([]dto.Choice, 0, len(domain.SeverityOrder))
		for _, s := range domain.SeverityOrder {
			out = append(out, dto.Choice{Value: string(s), Label: string(s)})
		}
		return out
	case "status":
		seen := map[string]bool{}
		for _, em := range b.evaluations {
			seen[string(em.rec.Status)] = true
		}
		for _, row := range b.buildControlRows("", b.evaluations) {
			if row.Status != "" {
				seen[row.Status] = true
			}
		}
		for _, rr := range b.buildResourceRows("") {
			if rr.row.Status != "" {
				seen[rr.row.Status] = true
			}
		}
		return choicesFromSet(seen, false)
	case "framework":
		out := make([]dto.Choice, 0, len(b.catalog.Frameworks))
		for _, f := range b.catalog.Frameworks {
			out = append(out, dto.Choice{Value: f.ID, Label: f.Name})
		}
		return out
	default:
		return []dto.Choice{}
	}
}

func choicesFromSet(set map[string]bool, labelValue bool) []dto.Choice {
	out := make([]dto.Choice, 0, len(set))
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, dto.Choice{Value: k, Label: k})
	}
	return out
}
