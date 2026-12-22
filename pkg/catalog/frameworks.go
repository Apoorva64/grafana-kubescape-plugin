// Package catalog provides the pinned Kubescape framework catalog bundled
// with the plugin. Builds must be deterministic; refresh frameworks.json only
// through a reviewed change that updates the pinned source revision.
package catalog

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed frameworks.json
var frameworksJSON []byte

type Framework struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	Controls     []string          `json:"controls"`
	ControlNames map[string]string `json:"controlNames"`
}

type Control struct {
	ControlID       string   `json:"controlID"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	LongDescription string   `json:"longDescription"`
	Remediation     string   `json:"remediation"`
	RulesNames      []string `json:"rulesNames"`
	References      []string `json:"references"`
}

type Catalog struct {
	Source           string             `json:"source"`
	Revision         string             `json:"revision"`
	SourcePath       string             `json:"sourcePath"`
	GeneratorVersion string             `json:"generatorVersion"`
	GeneratedAt      string             `json:"generatedAt"`
	Frameworks       []Framework        `json:"frameworks"`
	Controls         map[string]Control `json:"controls"`
}

// Load parses and validates the embedded pinned framework catalog.
func Load() (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(frameworksJSON, &c); err != nil {
		return nil, fmt.Errorf("parse framework catalog: %w", err)
	}
	if c.Revision == "" {
		return nil, fmt.Errorf("framework catalog missing pinned source revision")
	}
	seen := make(map[string]struct{}, len(c.Frameworks))
	for _, f := range c.Frameworks {
		if f.ID == "" {
			return nil, fmt.Errorf("framework catalog contains entry with empty id")
		}
		if _, ok := seen[f.ID]; ok {
			return nil, fmt.Errorf("framework catalog contains duplicate id %q", f.ID)
		}
		seen[f.ID] = struct{}{}
		for _, id := range f.Controls {
			if _, ok := c.Controls[id]; !ok {
				return nil, fmt.Errorf("framework %q references unknown control %q", f.ID, id)
			}
		}
	}
	return &c, nil
}

// ByID returns the framework with the given ID, if present.
func (c *Catalog) ByID(id string) (Framework, bool) {
	for _, f := range c.Frameworks {
		if f.ID == id {
			return f, true
		}
	}
	return Framework{}, false
}

// AllControlIDs returns the sorted union of all framework control memberships.
func (c *Catalog) AllControlIDs() []string {
	set := make(map[string]struct{})
	for _, f := range c.Frameworks {
		for _, id := range f.Controls {
			set[id] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// FrameworkIDsForControl returns sorted framework IDs containing controlID.
func (c *Catalog) FrameworkIDsForControl(controlID string) []string {
	var out []string
	for _, f := range c.Frameworks {
		for _, id := range f.Controls {
			if id == controlID {
				out = append(out, f.ID)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// ControlName returns the framework-specific name when present, else catalog name.
func (c *Catalog) ControlName(frameworkID, controlID string) (string, string) {
	if f, ok := c.ByID(frameworkID); ok {
		if n := strings.TrimSpace(f.ControlNames[controlID]); n != "" {
			return n, "catalog"
		}
	}
	if ctl, ok := c.Controls[controlID]; ok {
		if n := strings.TrimSpace(ctl.Name); n != "" {
			return n, "catalog"
		}
	}
	return controlID, "identifier"
}

// IDs returns catalog framework IDs in deterministic order.
func (c *Catalog) IDs() []string {
	out := make([]string, 0, len(c.Frameworks))
	for _, f := range c.Frameworks {
		out = append(out, f.ID)
	}
	return out
}
