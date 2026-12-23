package telemetry

import (
	"context"

	"github.com/grafana/grafana-plugin-sdk-go/backend/tracing"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// StartSpan creates an OpenTelemetry span using Grafana's plugin tracer.
// Grafana wires the SDK tracer to OTLP when plugin tracing is enabled; when
// tracing is disabled the SDK provides a no-op tracer.
func StartSpan(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	return tracing.DefaultTracer().Start(ctx, name, trace.WithAttributes(attrs...))
}

// EndSpan finishes span. A non-empty errCode is recorded as a safe, bounded
// error identifier; raw error strings and request data are never attached.
func EndSpan(span trace.Span, errCode string) {
	if span == nil {
		return
	}
	if errCode != "" {
		span.SetAttributes(attribute.String("error.code", errCode))
		span.SetStatus(codes.Error, errCode)
	}
	span.End()
}

// TraceID returns the active trace ID when present, for optional log
// correlation. It returns an empty string when tracing is disabled.
func TraceID(ctx context.Context) string {
	return tracing.TraceIDFromContext(ctx, false)
}
