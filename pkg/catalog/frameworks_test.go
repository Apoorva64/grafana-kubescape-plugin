package catalog

import "testing"

func TestLoadPinnedCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if c.Source != "kubescape/regolibrary" {
		t.Fatalf("unexpected source %q", c.Source)
	}
	if len(c.Revision) != 40 {
		t.Fatalf("expected pinned 40-char revision, got %q", c.Revision)
	}
	if len(c.Frameworks) == 0 {
		t.Fatal("expected non-empty framework list")
	}
	f, ok := c.ByID("nsaframework")
	if !ok {
		t.Fatal("expected nsaframework to be bundled")
	}
	if len(f.Controls) == 0 {
		t.Fatal("expected NSA framework controls")
	}
	if _, ok := c.ByID("cis-v1.10.0"); !ok {
		t.Fatal("expected CIS versions to remain separate")
	}
	if _, ok := c.ByID("cis-v1.12.0"); !ok {
		t.Fatal("expected CIS versions to remain separate")
	}
}
