package syncer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/myorg/backend/pkg/catalog"
	"github.com/myorg/backend/pkg/kubescape"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
)

type fakeObj struct {
	apiVersion string
	kind       string
	metadata   map[string]any
	spec       any
}

func (o *fakeObj) clone() map[string]any {
	m := map[string]any{
		"apiVersion": o.apiVersion, "kind": o.kind,
		"metadata": cloneMap(o.metadata), "spec": o.spec,
	}
	return m
}

func cloneMap(in map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		switch x := v.(type) {
		case map[string]string:
			m := map[string]any{}
			for kk, vv := range x {
				m[kk] = vv
			}
			out[k] = m
		case []string:
			out[k] = append([]string(nil), x...)
		default:
			out[k] = v
		}
	}
	return out
}

type fakeStorage struct {
	mu sync.Mutex

	discoveryStatus  int
	discoveryMissing map[string]bool
	discoveryScope   map[string]bool

	objects map[string]map[string]*fakeObj // resource -> ns/name -> object

	listCalls map[string]int
	getCalls  map[string]int
	objectGet map[string]int
	discCalls int

	failListPermanent map[string]int
	failListOnce      map[string]int
	failGetPermanent  map[string]int
	failGetOnce       map[string]int
	rawGetBody        map[string]string // resource|ns/name -> body override (malformed/etc)
	rawGetStatus      map[string]int
	listHook          func(f *fakeStorage, resource, token string, all []*fakeObj, w http.ResponseWriter) bool
	onList            func(resource string)
	blockUntil        chan struct{}
	requestStarted    chan struct{}
}

func newFakeStorage() *fakeStorage {
	return &fakeStorage{
		discoveryMissing: map[string]bool{}, discoveryScope: map[string]bool{},
		objects:   map[string]map[string]*fakeObj{},
		listCalls: map[string]int{}, getCalls: map[string]int{}, objectGet: map[string]int{},
		failListPermanent: map[string]int{}, failListOnce: map[string]int{},
		failGetPermanent: map[string]int{}, failGetOnce: map[string]int{},
		rawGetBody: map[string]string{}, rawGetStatus: map[string]int{},
	}
}

func (f *fakeStorage) put(resource, ns, name string, o *fakeObj) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.objects[resource] == nil {
		f.objects[resource] = map[string]*fakeObj{}
	}
	key := name
	if ns != "" {
		key = ns + "/" + name
	}
	f.objects[resource][key] = o
}

func (f *fakeStorage) delete(resource, ns, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := name
	if ns != "" {
		key = ns + "/" + name
	}
	delete(f.objects[resource], key)
}

func (f *fakeStorage) bump(resource, ns, name, rv string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := name
	if ns != "" {
		key = ns + "/" + name
	}
	if o := f.objects[resource][key]; o != nil {
		o.metadata["resourceVersion"] = rv
	}
}

func (f *fakeStorage) counts() (disc int, lists map[string]int, gets map[string]int, perObject map[string]int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	lists = map[string]int{}
	gets = map[string]int{}
	perObject = map[string]int{}
	for k, v := range f.listCalls {
		lists[k] = v
	}
	for k, v := range f.getCalls {
		gets[k] = v
	}
	for k, v := range f.objectGet {
		perObject[k] = v
	}
	return f.discCalls, lists, gets, perObject
}

func (f *fakeStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/apis/"+kubescape.StorageGroup+"/"+kubescape.StorageVersion {
		f.mu.Lock()
		f.discCalls++
		status := f.discoveryStatus
		f.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"message":"denied"}`))
			return
		}
		f.mu.Lock()
		resources := make([]map[string]any, 0, len(kubescape.Resources))
		for _, spec := range kubescape.Resources {
			if f.discoveryMissing[spec.Resource] {
				continue
			}
			namespaced := spec.Namespaced
			if v, ok := f.discoveryScope[spec.Resource]; ok {
				namespaced = v
			}
			resources = append(resources, map[string]any{
				"name": spec.Resource, "singularName": strings.ToLower(spec.Kind), "namespaced": namespaced, "kind": spec.Kind,
				"verbs": []string{"get", "list"},
			})
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": kubescape.StorageGroup + "/" + kubescape.StorageVersion, "resources": resources})
		return
	}
	prefix := "/apis/" + kubescape.StorageGroup + "/" + kubescape.StorageVersion + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	segs := strings.Split(rest, "/")
	var ns, resource, name string
	if len(segs) >= 4 && segs[0] == "namespaces" {
		ns, resource, name = segs[1], segs[2], segs[3]
	} else if len(segs) >= 1 {
		resource = segs[0]
		if len(segs) >= 2 {
			name = segs[1]
		}
	}
	if name == "" {
		f.handleList(w, r, resource)
		return
	}
	f.handleGet(w, r, resource, ns, name)
}

func (f *fakeStorage) handleList(w http.ResponseWriter, r *http.Request, resource string) {
	f.mu.Lock()
	f.listCalls[resource]++
	failOnce := f.failListOnce[resource]
	if failOnce > 0 {
		f.failListOnce[resource] = failOnce - 1
	}
	failPerm := f.failListPermanent[resource]
	allMap := f.objects[resource]
	all := make([]*fakeObj, 0, len(allMap))
	for _, o := range allMap {
		all = append(all, o)
	}
	sort.SliceStable(all, func(i, j int) bool {
		ni, _ := all[i].metadata["name"].(string)
		nj, _ := all[j].metadata["name"].(string)
		nsi, _ := all[i].metadata["namespace"].(string)
		nsj, _ := all[j].metadata["namespace"].(string)
		if nsi != nsj {
			return nsi < nsj
		}
		return ni < nj
	})
	hook := f.listHook
	onList := f.onList
	blockUntil := f.blockUntil
	requestStarted := f.requestStarted
	f.mu.Unlock()
	if blockUntil != nil {
		if requestStarted != nil {
			select {
			case requestStarted <- struct{}{}:
			default:
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-blockUntil:
		}
	}
	if failPerm != 0 {
		status := failPerm
		if status == 100 {
			status = http.StatusServiceUnavailable
		}
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(status)
		return
	}
	if failOnce > 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if hook != nil && hook(f, resource, r.URL.Query().Get("continue"), all, w) {
		return
	}
	if onList != nil {
		onList(resource)
	}
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	offset := 0
	if tok := r.URL.Query().Get("continue"); tok != "" {
		if strings.HasPrefix(tok, "tok-") {
			if n, err := strconv.Atoi(strings.TrimPrefix(tok, "tok-")); err == nil && n >= 0 && n <= len(all) {
				offset = n
			} else {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else {
			w.WriteHeader(http.StatusGone)
			return
		}
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	items := make([]map[string]any, 0, end-offset)
	for _, o := range all[offset:end] {
		items = append(items, map[string]any{"metadata": cloneMap(o.metadata)})
	}
	next := ""
	if end < len(all) {
		next = "tok-" + strconv.Itoa(end)
	}
	kind := ""
	for _, spec := range kubescape.Resources {
		if spec.Resource == resource {
			kind = spec.Kind + "List"
		}
	}
	body := map[string]any{
		"kind": kind, "apiVersion": kubescape.StorageGroup + "/" + kubescape.StorageVersion,
		"metadata": map[string]any{"resourceVersion": "collection-constant", "continue": next},
		"items":    items,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeStorage) handleGet(w http.ResponseWriter, r *http.Request, resource, ns, name string) {
	key := name
	if ns != "" {
		key = ns + "/" + name
	}
	f.mu.Lock()
	f.getCalls[resource]++
	f.objectGet[resource+"|"+key]++
	objKey := resource + "|" + key
	raw, hasRaw := f.rawGetBody[objKey]
	rawStatus := f.rawGetStatus[objKey]
	failOnce := f.failGetOnce[objKey]
	if failOnce > 0 {
		f.failGetOnce[objKey] = failOnce - 1
	}
	failPerm := f.failGetPermanent[objKey]
	o := f.objects[resource][key]
	var bodyBytes []byte
	if o != nil {
		bodyBytes, _ = json.Marshal(o.clone())
	}
	f.mu.Unlock()
	if rawStatus != 0 {
		w.WriteHeader(rawStatus)
		return
	}
	if failPerm != 0 {
		w.WriteHeader(failPerm)
		return
	}
	if failOnce > 0 {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if hasRaw {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(raw))
		return
	}
	if o == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(bodyBytes)
}

func newTestSyncer(t *testing.T, fake *fakeStorage, mutate func(*policy.Profile)) (*Syncer, *fakeStorage, *store.Manager) {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	yaml := `profileId: sync-test
clusterId: cluster-sync
appId: kubescape-security-app
grafanaNamespace: default
connectionMode: in-cluster
kubescapeNamespace: kubescape
policyGeneration: "1"
namespaceCeiling: [shop, kubescape]
bindings:
  - role: Admin
    namespaces: [shop, kubescape]
    clusterScoped: true
    unrestricted: true
    operate: true
evidenceMode: disabled
`
	p, err := policy.ParseProfileForTest([]byte(yaml), "/tmp/profile.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p.Limits.RequestsPerSecond = 1000
	p.Limits.Burst = 1000
	p.Limits.QueryConcurrency = 16
	if mutate != nil {
		mutate(p)
	}
	client := kubescape.NewClientWithHTTP(server.URL, server.Client(), p.Limits)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	mgr := store.NewManager()
	s, err := New(p, client, cat, mgr)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Now().UTC() }
	return s, fake, mgr
}

func testDigest(ch byte, n int) string {
	return "sha256:" + strings.Repeat(string(ch), 64)
}

func vmsTestObject(ns, name, targetNS, targetName, container, tag, digest, scanID, reportNS, reportName, uid, rv string) *fakeObj {
	now := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	return &fakeObj{
		apiVersion: kubescape.StorageGroup + "/" + kubescape.StorageVersion,
		kind:       "VulnerabilityManifestSummary",
		metadata: map[string]any{
			"name": name, "namespace": ns, "uid": uid, "resourceVersion": rv,
			"labels": map[string]any{
				"kubescape.io/context": "non-filtered", "kubescape.io/workload-kind": "deployment",
				"kubescape.io/workload-api-group": "apps", "kubescape.io/workload-api-version": "v1",
				"kubescape.io/workload-name": targetName, "kubescape.io/workload-namespace": targetNS,
				"kubescape.io/workload-container-name": container,
			},
			"annotations": map[string]any{
				"kubescape.io/image-id": tag + "@" + digest, "kubescape.io/image-tag": tag,
				"kubescape.io/resolved-platform": "linux/amd64", "kubescape.io/scan-id": scanID,
				"kubescape.io/status": "ready", "kubescape.io/tool-version": "v1.55.0",
				"kubescape.io/timestamp": now,
			},
		},
		spec: map[string]any{
			"severities": map[string]any{
				"critical": map[string]any{"all": 0}, "high": map[string]any{"all": 1},
				"medium": map[string]any{"all": 0}, "low": map[string]any{"all": 0},
				"negligible": map[string]any{"all": 0}, "unknown": map[string]any{"all": 0},
			},
			"vulnerabilitiesRef": map[string]any{
				"all":      map[string]any{"kind": "vulnerabilitymanifests", "namespace": reportNS, "name": reportName},
				"relevant": map[string]any{"kind": "", "namespace": "", "name": ""},
			},
		},
	}
}

func vmTestObject(ns, name, tag, digest, scanID, uid, rv string, empty bool) *fakeObj {
	now := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	matches := []any{}
	if !empty {
		matches = append(matches, map[string]any{
			"artifact": map[string]any{
				"name": "openssl", "version": "1.0", "type": "deb", "purl": "pkg:deb/debian/openssl@1.0",
				"locations": []any{map[string]any{"path": "/usr/lib/openssl"}},
			},
			"vulnerability": map[string]any{
				"id": "CVE-2024-0001", "namespace": "nvd", "severity": "High",
				"description": "test finding", "dataSource": "nvd",
				"urls":       []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-0001"},
				"cvss":       []any{map[string]any{"version": "3.1", "vector": "CVSS:3.1/AV:N", "metrics": map[string]any{"baseScore": 7.5}}},
				"fix":        map[string]any{"state": "fixed", "versions": []string{"1.0.1"}},
				"advisories": []any{},
			},
			"relatedVulnerabilities": nil,
			"matchDetails":           []any{},
		})
	}
	return &fakeObj{
		apiVersion: kubescape.StorageGroup + "/" + kubescape.StorageVersion,
		kind:       "VulnerabilityManifest",
		metadata: map[string]any{
			"name": name, "namespace": ns, "uid": uid, "resourceVersion": rv,
			"labels": map[string]any{"kubescape.io/context": "non-filtered"},
			"annotations": map[string]any{
				"kubescape.io/image-id": tag + "@" + digest, "kubescape.io/image-tag": tag,
				"kubescape.io/resolved-platform": "linux/amd64", "kubescape.io/scan-id": scanID,
				"kubescape.io/status": "ready", "kubescape.io/tool-version": "v1.55.0", "kubescape.io/timestamp": now,
			},
		},
		spec: map[string]any{
			"metadata": map[string]any{
				"report": map[string]any{"createdAt": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)},
				"tool":   map[string]any{"name": "", "version": "v0.121.0"}, "withRelevancy": false,
			},
			"payload": map[string]any{
				"descriptor": map[string]any{"name": "", "version": ""},
				"distro":     map[string]any{"name": "debian", "version": "10"},
				"source":     map[string]any{"type": "image"},
				"matches":    matches,
			},
		},
	}
}

func addBasicVulnObjects(fake *fakeStorage, ns, name string) (vmsKey, vmKey string) {
	digest := testDigest('a', 64)
	vmsKey = ns + "/" + name
	vmKey = "kubescape/report-1"
	fake.put("vulnerabilitymanifestsummaries", ns, name, vmsTestObject(ns, name, ns, "web", "app", "docker.io/library/app:1", digest, "scan-1", "kubescape", "report-1", "uid-vms", "1"))
	fake.put("vulnerabilitymanifests", "kubescape", "report-1", vmTestObject("kubescape", "report-1", "docker.io/library/app:1", digest, "scan-1", "uid-vm", "1", false))
	return
}

var _ = fmt.Sprintf
