package kubescape

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend/tracing"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/myorg/backend/pkg/policy"
)

func TestStorageRequestTracingAndPropagation(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previous := otel.GetTracerProvider()
	previousPropagator := otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	tracing.InitDefaultTracer(otel.Tracer("kubescape-test"))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(previous)
		otel.SetTextMapPropagator(previousPropagator)
		tracing.InitDefaultTracer(otel.Tracer("noop"))
	})

	var mu sync.Mutex
	var traceparent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		traceparent = r.Header.Get("traceparent")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"APIResourceList","resources":[]}`))
	}))
	defer server.Close()

	client := NewClientWithHTTP(server.URL, server.Client(), policy.DefaultLimitsConfig())
	if _, err := client.Discover(context.Background()); err != nil {
		t.Fatalf("discover failed: %v", err)
	}
	ended := recorder.Ended()
	var discover sdktrace.ReadOnlySpan
	var request sdktrace.ReadOnlySpan
	for _, span := range ended {
		switch span.Name() {
		case "kubescape.storage.discover":
			discover = span
		case "kubescape.storage.request":
			request = span
		}
	}
	if discover == nil || request == nil {
		t.Fatalf("missing storage spans: %d recorded", len(ended))
	}
	if request.Parent().SpanID() != discover.SpanContext().SpanID() {
		t.Fatalf("storage request span is not a child of discover span")
	}
	mu.Lock()
	header := traceparent
	mu.Unlock()
	traceID := discover.SpanContext().TraceID().String()
	if !strings.HasPrefix(header, "00-"+traceID+"-") {
		t.Fatalf("traceparent = %q, want trace ID %s", header, traceID)
	}
	attrs := map[string]string{}
	for _, kv := range request.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	if attrs["kubescape.source"] != "discovery" || attrs["http.request.method"] != http.MethodGet ||
		attrs["http.response.status_code"] != "200" {
		t.Fatalf("storage request span attrs = %+v", attrs)
	}
	for _, span := range ended {
		for _, kv := range span.Attributes() {
			if strings.Contains(kv.Value.String(), server.URL) {
				t.Fatalf("span %q leaked upstream URL in attribute %q", span.Name(), kv.Key)
			}
		}
	}
}
