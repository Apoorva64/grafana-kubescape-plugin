package syncer

import (
	"context"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend/tracing"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestSyncPassTracingSpans(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	tracing.InitDefaultTracer(otel.Tracer("syncer-test"))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(previous)
		tracing.InitDefaultTracer(otel.Tracer("noop"))
	})

	fake := newFakeStorage()
	addBasicVulnObjects(fake, "shop", "deployment-web-app")
	s, _, mgr := newTestSyncer(t, fake, nil)
	s.ReconcileNow(context.Background())
	if mgr.Vulnerabilities() == nil {
		t.Fatal("sync did not publish a vulnerability snapshot")
	}

	ended := recorder.Ended()
	counts := map[string]int{}
	byName := map[string]sdktrace.ReadOnlySpan{}
	for _, span := range ended {
		counts[span.Name()]++
		if _, ok := byName[span.Name()]; !ok {
			byName[span.Name()] = span
		}
	}
	for _, name := range []string{
		"kubescape.sync.pass",
		"kubescape.sync.discover",
		"kubescape.storage.discover",
		"kubescape.storage.request",
		"kubescape.sync.inventory",
		"kubescape.storage.list",
		"kubescape.sync.fetch",
		"kubescape.sync.get",
		"kubescape.storage.get",
		"kubescape.sync.snapshot",
		"kubescape.sync.publish",
	} {
		if counts[name] == 0 {
			t.Fatalf("missing span %q; recorded spans=%v", name, counts)
		}
	}
	if counts["kubescape.sync.snapshot"] != 2 {
		t.Fatalf("snapshot span count = %d, want 2", counts["kubescape.sync.snapshot"])
	}

	pass := byName["kubescape.sync.pass"]
	discover := byName["kubescape.sync.discover"]
	inventory := byName["kubescape.sync.inventory"]
	fetch := byName["kubescape.sync.fetch"]
	if discover.Parent().SpanID() != pass.SpanContext().SpanID() {
		t.Fatalf("discover span is not a child of sync pass")
	}
	if inventory.Parent().SpanID() != pass.SpanContext().SpanID() {
		t.Fatalf("inventory span is not a child of sync pass")
	}
	if fetch.Parent().SpanID() != pass.SpanContext().SpanID() {
		t.Fatalf("fetch span is not a child of sync pass")
	}
	discAttrs := stringAttrs(byName["kubescape.storage.discover"])
	if discAttrs["kubescape.source"] != "discovery" || discAttrs["kubescape.storage.sources"] == "" {
		t.Fatalf("discovery span attrs = %+v", discAttrs)
	}
	listAttrs := stringAttrs(byName["kubescape.storage.list"])
	if listAttrs["kubescape.purpose"] != "inventory" || listAttrs["kubescape.source"] == "" {
		t.Fatalf("list span attrs = %+v", listAttrs)
	}
	passAttrs := stringAttrs(pass)
	if passAttrs["kubescape.sync.result"] != "completed" {
		t.Fatalf("pass span attrs = %+v", passAttrs)
	}

	// A clean pass with no source data changes reuses the published snapshot
	// instead of rebuilding and republishing it.
	recorder.Reset()
	s.ReconcileNow(context.Background())
	counts = map[string]int{}
	for _, span := range recorder.Ended() {
		counts[span.Name()]++
	}
	if counts["kubescape.sync.snapshot"] != 0 {
		t.Fatalf("clean pass rebuilt snapshots: %v", counts)
	}
	if mgr.Vulnerabilities() == nil || mgr.Compliance() == nil {
		t.Fatal("clean pass lost published snapshots")
	}
}

func stringAttrs(span sdktrace.ReadOnlySpan) map[string]string {
	out := map[string]string{}
	if span == nil {
		return out
	}
	for _, kv := range span.Attributes() {
		out[string(kv.Key)] = kv.Value.String()
	}
	return out
}
