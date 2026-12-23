package kubescape

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/myorg/backend/pkg/policy"
)

func TestRequestReservesKnownContentLength(t *testing.T) {
	payload := []byte(`{"kind":"APIResourceList","resources":[]}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer server.Close()

	limits := policy.DefaultLimitsConfig()
	limits.MaxConcurrentDecode = 128
	limits.RequestsPerSecond = 100
	limits.Burst = 100
	client := NewClientWithHTTP(server.URL, server.Client(), limits)
	_, lr, cancel, err := client.request(context.Background(), http.MethodGet, "/apis/test", nil, time.Second, 128, "discovery", "discovery")
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if lr.reservation != int64(len(payload)) {
		t.Fatalf("reservation = %d, want Content-Length %d", lr.reservation, len(payload))
	}
	if client.decodeBytes.used != int64(len(payload)) {
		t.Fatalf("decode semaphore used = %d, want %d", client.decodeBytes.used, len(payload))
	}
	lr.release()
	if client.decodeBytes.used != 0 {
		t.Fatalf("decode semaphore used after release = %d, want 0", client.decodeBytes.used)
	}
}
