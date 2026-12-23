package kubescape

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"

	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/telemetry"
)

// ListItem is one metadata inventory entry.
type ListItem struct {
	Metadata ObjectMetadata
}

type ListPage struct {
	Kind            string
	ResourceVersion string
	Continue        string
	Items           []ListItem
}

type DiscoverySource struct {
	Present      bool
	Namespaced   bool
	Kind         string
	ScopeMatches bool
}

type Discovery struct {
	Sources map[Source]DiscoverySource
}

type limitedReader struct {
	r           io.Reader
	limit       int64
	used        int64
	resource    string
	sem         *ByteSemaphore
	reservation int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.used >= l.limit {
		// Allow reading the single byte beyond the limit to detect overflow.
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			return 0, &APIError{Kind: ErrKindTooLarge, Code: "response_too_large", Resource: l.resource}
		}
		if err == nil {
			return 0, &APIError{Kind: ErrKindTooLarge, Code: "response_too_large", Resource: l.resource}
		}
		return 0, err
	}
	maxRead := l.limit - l.used + 1
	if int64(len(p)) > maxRead {
		p = p[:maxRead]
	}
	n, err := l.r.Read(p)
	l.used += int64(n)
	if l.used > l.limit {
		return 0, &APIError{Kind: ErrKindTooLarge, Code: "response_too_large", Resource: l.resource}
	}
	return n, err
}

// release returns the request's reserved decode budget.
func (l *limitedReader) release() {
	if l == nil || l.sem == nil || l.reservation <= 0 {
		return
	}
	l.sem.Release(l.reservation)
	l.reservation = 0
}

// Client is the bounded, rate-limited read-only storage client.
type Client struct {
	base        string
	http        *http.Client
	limiter     *RateLimiter
	decodeBytes *ByteSemaphore
	limits      policy.LimitsConfig
	now         func() time.Time
}

func NewClient(cfg *rest.Config, limits policy.LimitsConfig) (*Client, error) {
	if cfg == nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "rest_config_missing"}
	}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "http_client_unavailable"}
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Host == "" {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "api_origin_invalid"}
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "api_origin_requires_https"}
	}
	return NewClientWithHTTP(strings.TrimRight(u.String(), "/"), hc, limits), nil
}

func NewClientWithHTTP(base string, hc *http.Client, limits policy.LimitsConfig) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 0}
	}
	return &Client{
		base:        strings.TrimRight(base, "/"),
		http:        hc,
		limiter:     NewRateLimiter(limits.RequestsPerSecond, limits.Burst),
		decodeBytes: NewByteSemaphore(limits.MaxConcurrentDecode),
		limits:      limits,
		now:         time.Now,
	}
}

func (c *Client) timeout(seconds int) time.Duration {
	if seconds <= 0 {
		return 30 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

func (c *Client) request(ctx context.Context, method, path string, query url.Values, timeout time.Duration, maxBytes int64, resource, purpose string) (respOut *http.Response, lrOut *limitedReader, cancelOut context.CancelFunc, errOut error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.storage.request",
		attribute.String("kubescape.source", resource),
		attribute.String("http.request.method", method),
		attribute.String("kubescape.purpose", purpose),
	)
	defer func() {
		if respOut != nil {
			span.SetAttributes(attribute.Int("http.response.status_code", respOut.StatusCode))
		}
		telemetry.EndSpan(span, traceErrorCode(errOut))
	}()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	waitStart := time.Now()
	if err := c.limiter.Wait(reqCtx); err != nil {
		cancel()
		if reqCtx.Err() == context.DeadlineExceeded {
			return nil, nil, nil, reqCtx.Err()
		}
		return nil, nil, nil, err
	}
	telemetry.ObserveLimiterWait(resource, time.Since(waitStart))
	reqStart := time.Now()
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, target, nil)
	if err != nil {
		cancel()
		return nil, nil, nil, &APIError{Kind: ErrKindMalformed, Code: "request_build_failed"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "apoorva64-kubescape-app/read-only")
	// Propagate W3C trace context to the Kubernetes API endpoint when sampled.
	otel.GetTextMapPropagator().Inject(reqCtx, propagation.HeaderCarrier(req.Header))
	resp, err := c.http.Do(req)
	if err != nil {
		telemetry.ObserveKubernetesRequest(resource, strings.ToLower(method), purpose, 0, reqStart)
		cancel()
		return nil, nil, nil, classifyTransportError(reqCtx, err)
	}
	telemetry.ObserveKubernetesRequest(resource, strings.ToLower(method), purpose, resp.StatusCode, reqStart)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusTooManyRequests {
			telemetry.MarkThrottled(resource)
		}
		span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
		ae := classError(resp.StatusCode, resp.Header, resource)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		return nil, nil, nil, ae
	}
	if maxBytes <= 0 {
		maxBytes = c.limits.MaxObjectBytes
	}
	reservation := maxBytes
	if resp.ContentLength > 0 && resp.ContentLength < reservation {
		reservation = resp.ContentLength
	}
	if c.decodeBytes != nil {
		if err := c.decodeBytes.Acquire(reqCtx, reservation); err != nil {
			_ = resp.Body.Close()
			cancel()
			return nil, nil, nil, classifyTransportError(reqCtx, err)
		}
	}
	lr := &limitedReader{r: resp.Body, limit: maxBytes, resource: resource, sem: c.decodeBytes, reservation: reservation}
	return resp, lr, cancel, nil
}

func classifyTransportError(ctx context.Context, err error) error {
	if ctx.Err() == context.DeadlineExceeded {
		return &APIError{Kind: ErrKindTransient, Code: "source_timeout"}
	}
	if ctx.Err() == context.Canceled {
		return ctx.Err()
	}
	return &APIError{Kind: ErrKindTransient, Code: "source_network"}
}

func traceErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var ae *APIError
	if errors.As(err, &ae) && ae.Code != "" {
		return ae.Code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "source_timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "request_canceled"
	}
	return "storage_error"
}

func (c *Client) Discover(ctx context.Context) (out *Discovery, err error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.storage.discover",
		attribute.String("kubescape.source", "discovery"),
		attribute.String("kubescape.purpose", "discovery"),
	)
	defer func() {
		if err == nil && out != nil {
			span.SetAttributes(attribute.Int("kubescape.storage.sources", len(out.Sources)))
		}
		telemetry.EndSpan(span, traceErrorCode(err))
	}()
	spec := ResourceSpec{}
	resp, lr, cancel, err := c.request(ctx, http.MethodGet, spec.APIPath(), nil, c.timeout(c.limits.ListTimeoutSeconds), 8<<20, "discovery", "discovery")
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer lr.release()
	defer func() { _ = resp.Body.Close() }()
	var payload struct {
		Kind      string `json:"kind"`
		Resources []struct {
			Name       string   `json:"name"`
			Namespaced bool     `json:"namespaced"`
			Kind       string   `json:"kind"`
			Verbs      []string `json:"verbs"`
		} `json:"resources"`
	}
	if err := json.NewDecoder(lr).Decode(&payload); err != nil {
		return nil, decodeError(err)
	}
	if payload.Kind != "" && payload.Kind != "APIResourceList" {
		return nil, malformed("unexpected discovery kind")
	}
	out = &Discovery{Sources: map[Source]DiscoverySource{}}
	for _, r := range Resources {
		ds := DiscoverySource{ScopeMatches: true}
		for _, pr := range payload.Resources {
			if pr.Name != r.Resource {
				continue
			}
			ds.Present = true
			ds.Namespaced = pr.Namespaced
			ds.Kind = pr.Kind
			ds.ScopeMatches = pr.Namespaced == r.Namespaced
			break
		}
		out.Sources[r.Source] = ds
	}
	return out, nil
}

func (c *Client) ListPage(ctx context.Context, spec ResourceSpec, namespace, continueToken string) (page *ListPage, err error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.storage.list",
		attribute.String("kubescape.source", string(spec.Source)),
		attribute.String("kubescape.purpose", "inventory"),
	)
	var decoded *limitedReader
	defer func() {
		if err == nil && page != nil {
			span.SetAttributes(
				attribute.Int("kubescape.storage.items", len(page.Items)),
				attribute.Bool("kubescape.storage.has_more", page.Continue != ""),
			)
		}
		if decoded != nil {
			span.SetAttributes(attribute.Int64("kubescape.storage.decoded_bytes", decoded.used))
		}
		telemetry.EndSpan(span, traceErrorCode(err))
	}()
	query := url.Values{}
	if c.limits.ListPageSize > 0 {
		query.Set("limit", fmt.Sprintf("%d", c.limits.ListPageSize))
	}
	if continueToken != "" {
		query.Set("continue", continueToken)
	}
	resp, lr, cancel, err := c.request(ctx, http.MethodGet, spec.CollectionPath(namespace), query, c.timeout(c.limits.ListTimeoutSeconds), c.limits.MaxListPageBytes, string(spec.Source), "inventory")
	decoded = lr
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer lr.release()
	defer func() { _ = resp.Body.Close() }()
	defer func() { telemetry.AddDecodedBytes(string(spec.Source), "list", lr.used) }()

	dec := json.NewDecoder(lr)
	if err := beginObject(dec); err != nil {
		return nil, decodeError(err)
	}
	page = &ListPage{}
	for {
		key, closing, err := readObjectToken(dec)
		if err != nil {
			return nil, decodeError(err)
		}
		if closing {
			break
		}
		switch key {
		case "kind":
			if err := dec.Decode(&page.Kind); err != nil {
				return nil, decodeError(err)
			}
		case "metadata":
			var lm struct {
				ResourceVersion string `json:"resourceVersion"`
				Continue        string `json:"continue"`
			}
			if err := dec.Decode(&lm); err != nil {
				return nil, decodeError(err)
			}
			if len(lm.Continue) > 4096 {
				return nil, malformed("continuation token too long")
			}
			page.ResourceVersion = lm.ResourceVersion
			page.Continue = lm.Continue
		case "items":
			tok, err := dec.Token()
			if err != nil {
				return nil, decodeError(err)
			}
			if tok == nil {
				return nil, malformed("items must be an array")
			}
			if d, ok := tok.(json.Delim); !ok || d != '[' {
				return nil, malformed("items must be an array")
			}
			for dec.More() {
				var item struct {
					Metadata metav1.ObjectMeta `json:"metadata"`
				}
				if err := dec.Decode(&item); err != nil {
					return nil, decodeError(err)
				}
				m, err := toObjectMetadata(item.Metadata, spec.Kind, "")
				if err != nil {
					return nil, err
				}
				if m.Name == "" {
					return nil, malformed("list item missing name")
				}
				if m.UID == "" || m.RV == "" {
					return nil, malformed("list item missing identity version")
				}
				if spec.Namespaced && m.Namespace == "" {
					return nil, malformed("namespaced list item missing namespace")
				}
				if !spec.Namespaced && m.Namespace != "" {
					return nil, malformed("cluster-scoped list item has namespace")
				}
				page.Items = append(page.Items, ListItem{Metadata: m})
				if len(page.Items) > 20000 {
					return nil, &APIError{Kind: ErrKindTooLarge, Code: "response_too_large", Resource: string(spec.Source)}
				}
			}
			if _, err := dec.Token(); err != nil { // closing ]
				return nil, decodeError(err)
			}
		default:
			if err := skipValue(dec); err != nil {
				return nil, decodeError(err)
			}
		}
	}
	if page.Kind != "" && page.Kind != spec.Kind+"List" {
		return nil, malformed("unexpected list kind")
	}
	return page, nil
}

func (c *Client) GetObject(ctx context.Context, spec ResourceSpec, namespace, name, expectedUID, expectedRV string) (obj *Object, err error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.storage.get",
		attribute.String("kubescape.source", string(spec.Source)),
		attribute.String("kubescape.purpose", "change"),
	)
	var decoded *limitedReader
	defer func() {
		if decoded != nil {
			span.SetAttributes(attribute.Int64("kubescape.storage.decoded_bytes", decoded.used))
		}
		telemetry.EndSpan(span, traceErrorCode(err))
	}()
	resp, lr, cancel, err := c.request(ctx, http.MethodGet, spec.ObjectPath(namespace, name), nil, c.timeout(c.limits.GetTimeoutSeconds), c.limits.MaxObjectBytes, string(spec.Source), "change")
	decoded = lr
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer lr.release()
	defer func() { _ = resp.Body.Close() }()
	defer func() { telemetry.AddDecodedBytes(string(spec.Source), "get", lr.used) }()
	obj, err = DecodeEnvelope(lr, spec)
	if err != nil {
		return nil, decodeError(err)
	}
	if err := ValidateIdentity(obj, expectedUID, expectedRV, namespace, name); err != nil {
		return nil, err
	}
	if obj.Metadata.Kind != "" && obj.Metadata.Kind != spec.Kind {
		return nil, &APIError{Kind: ErrKindMalformed, Code: "object_kind_mismatch", Resource: string(spec.Source)}
	}
	if obj.Metadata.APIVersion != "" && obj.Metadata.APIVersion != StorageGroup+"/"+StorageVersion {
		return nil, &APIError{Kind: ErrKindMalformed, Code: "object_version_unsupported", Resource: string(spec.Source)}
	}
	return obj, nil
}

// CloseIdleConnections releases idle transport connections on disposal.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
