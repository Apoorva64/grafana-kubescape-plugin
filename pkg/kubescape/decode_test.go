package kubescape

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/myorg/backend/pkg/domain"
)

func resourceSpec(source Source) ResourceSpec {
	spec, _ := ResourceBySource(source)
	return spec
}

func TestDecodeGeneratedVMSAndVM(t *testing.T) {
	vms := `{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"VulnerabilityManifestSummary","metadata":{"name":"s","namespace":"shop","uid":"u1","resourceVersion":"7","labels":{"kubescape.io/workload-kind":"deployment","kubescape.io/workload-name":"web","kubescape.io/workload-namespace":"shop","kubescape.io/workload-container-name":"app","kubescape.io/workload-api-group":"apps","kubescape.io/workload-api-version":"v1"},"annotations":{"kubescape.io/image-id":"docker.io/library/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kubescape.io/image-tag":"docker.io/library/app:1","kubescape.io/status":"ready","kubescape.io/timestamp":"1797969344","kubescape.io/scan-id":"s1","kubescape.io/tool-version":"v1.55.0"}},"spec":{"severities":{"critical":{"all":0}},"vulnerabilitiesRef":{"all":{"kind":"vulnerabilitymanifests","namespace":"kubescape","name":"r1"},"relevant":{"kind":"","namespace":"","name":""}}}}`
	obj, err := DecodeEnvelope(strings.NewReader(vms), resourceSpec(SourceVMS))
	if err != nil {
		t.Fatal(err)
	}
	if obj.Summary == nil || !obj.Summary.SpecValid || obj.Summary.RefAll.Name != "r1" || obj.Summary.RefAll.Namespace != "kubescape" {
		t.Fatalf("summary decode: %+v", obj.Summary)
	}
	if obj.Summary.TargetKind != "deployment" || obj.Summary.TargetName != "web" || obj.Summary.ContainerName != "app" {
		t.Fatalf("labels decode: %+v", obj.Summary)
	}
	if obj.Metadata.UID != "u1" || obj.Metadata.RV != "7" {
		t.Fatalf("metadata decode: %+v", obj.Metadata)
	}

	vm := `{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"VulnerabilityManifest","metadata":{"name":"r1","namespace":"kubescape","uid":"u2","resourceVersion":"3","annotations":{"kubescape.io/image-id":"docker.io/library/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kubescape.io/image-tag":"docker.io/library/app:1","kubescape.io/resolved-platform":"linux/amd64","kubescape.io/scan-id":"s1","kubescape.io/status":"ready","kubescape.io/tool-version":"v1.55.0"}},"spec":{"metadata":{"report":{"createdAt":"2026-12-22T19:55:59Z"},"tool":{"name":"grype","version":"v0.121.0"},"withRelevancy":true},"payload":{"descriptor":{"name":"","version":"","db":{"built":"x"}},"distro":{"name":"debian","version":"10"},"source":{"type":"image"},"ignoredMatches":null,"matches":[{"artifact":{"name":"openssl","version":"1.0","type":"deb","purl":"pkg:deb/debian/openssl@1.0","locations":[{"path":"/usr/lib/x"}]},"vulnerability":{"id":"CVE-2024-0001","namespace":"nvd","severity":"High","description":"d","urls":["https://nvd.nist.gov/x"],"cvss":[{"version":"3.1","vector":"v","metrics":{"baseScore":7.5}}],"fix":{"state":"fixed","versions":["1.0.1"]},"advisories":[]},"relatedVulnerabilities":null,"matchDetails":[]}]}}}`
	obj2, err := DecodeEnvelope(strings.NewReader(vm), resourceSpec(SourceVM))
	if err != nil {
		t.Fatal(err)
	}
	rep := obj2.Report
	if !rep.ReportValid || !rep.WithRelevancy || rep.Tool != "grype v0.121.0" || rep.Distro != "debian 10" || len(rep.Matches) != 1 {
		t.Fatalf("vm decode: %+v", rep)
	}
	m := rep.Matches[0]
	if m.VulnID != "CVE-2024-0001" || m.SeverityRaw != "High" || len(m.CVSS) != 1 || !m.CVSS[0].HasScore || m.CVSS[0].BaseScore != 7.5 || m.FixState != "fixed" {
		t.Fatalf("match decode: %+v", m)
	}
	if rep.ReportTime == nil || rep.Meta.ScanTime == nil {
		t.Fatal("report scan time missing")
	}
}

func TestDecodePartialMatchAndNullMatchesT20(t *testing.T) {
	base := `{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"VulnerabilityManifest","metadata":{"name":"r","namespace":"kubescape","uid":"u","resourceVersion":"1"},"spec":{"payload":{"descriptor":{},"distro":{"name":"d","version":"1"},"source":{"type":"image"},"matches":[VALID,{"artifact":"bad","vulnerability":{}}]}}}`
	valid := `{"artifact":{"name":"a","version":"1","type":"deb","locations":[{"path":"/x"}]},"vulnerability":{"id":"CVE-2024-0001","namespace":"nvd","severity":"High","fix":{"state":"fixed","versions":["2"]},"cvss":[],"urls":[]},"relatedVulnerabilities":null}`
	obj, err := DecodeEnvelope(strings.NewReader(strings.Replace(base, "VALID", valid, 1)), resourceSpec(SourceVM))
	if err != nil {
		t.Fatal(err)
	}
	if !obj.Report.ReportValid || !obj.Report.Partial || obj.Report.OmittedMatches != 1 || len(obj.Report.Matches) != 1 {
		t.Fatalf("partial match decode: %+v", obj.Report)
	}
	nullMatches := strings.Replace(base, "VALID", valid, 1)
	nullMatches = strings.Replace(nullMatches, `"matches":[`+valid+`,{"artifact":"bad","vulnerability":{}}]`, `"matches":null`, 1)
	obj2, err := DecodeEnvelope(strings.NewReader(nullMatches), resourceSpec(SourceVM))
	if err != nil {
		t.Fatal(err)
	}
	if obj2.Report.ReportValid || obj2.Report.RejectReason != "null_matches_unsupported" {
		t.Fatalf("null matches rejected reason: %+v", obj2.Report)
	}
}

type failingReader struct {
	data []byte
	pos  int
	err  error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.pos >= len(f.data) {
		return 0, f.err
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	if f.pos >= len(f.data) {
		return n, f.err
	}
	return n, nil
}

func TestDecodeTruncatedMidArrayT20(t *testing.T) {
	prefix := `{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"VulnerabilityManifest","metadata":{"name":"r","namespace":"kubescape","uid":"u","resourceVersion":"1"},"spec":{"payload":{"descriptor":{},"distro":{"name":"d","version":"1"},"source":{"type":"image"},"matches":[{"artifact":{"name":"a","version":"1","type":"deb","locations":[]},"vulnerability":{"id":"CVE-2024-0001","severity":"High","fix":{"state":"fixed"},"cvss":[],"urls":[]}` + `,`
	r := &failingReader{data: []byte(prefix), err: context.Canceled}
	obj, err := DecodeEnvelope(r, resourceSpec(SourceVM))
	if err == nil || obj != nil {
		t.Fatalf("truncated array must fail, got obj=%+v err=%v", obj, err)
	}
	if errors.Is(err, nil) {
		t.Fatal("expected non-nil error")
	}
	// A fresh decode of a complete document succeeds after the failure.
	full := `{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"VulnerabilityManifest","metadata":{"name":"r","namespace":"kubescape","uid":"u","resourceVersion":"1"},"spec":{"payload":{"descriptor":{},"distro":{"name":"d","version":"1"},"source":{"type":"image"},"matches":[]}}}`
	obj2, err := DecodeEnvelope(strings.NewReader(full), resourceSpec(SourceVM))
	if err != nil || obj2.Report.ReportValid != true {
		t.Fatalf("clean empty matches should be valid after recovery: %v %+v", err, obj2)
	}
	_ = domain.OutcomeAnalyzed
	_ = io.EOF
}

func TestLimitedReaderReleaseReturnsReservation(t *testing.T) {
	sem := NewByteSemaphore(16)
	if err := sem.Acquire(context.Background(), 4); err != nil {
		t.Fatal(err)
	}
	lr := &limitedReader{
		r:           strings.NewReader("shop"),
		limit:       128,
		resource:    "test",
		sem:         sem,
		reservation: 4,
	}
	n, err := lr.Read(make([]byte, 64))
	if err != nil || n != 4 {
		t.Fatalf("read = %d, %v", n, err)
	}
	if sem.used != 4 {
		t.Fatalf("semaphore used = %d, want reservation 4", sem.used)
	}
	lr.release()
	if sem.used != 0 {
		t.Fatalf("semaphore used after release = %d, want 0", sem.used)
	}
}
