package kubescape

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/myorg/backend/pkg/domain"
	storagev1beta1 "github.com/myorg/backend/pkg/kubescape/storagev1beta1"
)

const futureSkew = 5 * time.Minute

// ObjectMetadata is the bounded envelope metadata retained for inventory.
type ObjectMetadata struct {
	UID         string
	RV          string
	Namespace   string
	Name        string
	Kind        string
	APIVersion  string
	CreatedAt   *time.Time
	DeletedAt   *time.Time
	Labels      map[string]string
	Annotations map[string]string
}

func parseRFC3339(raw string) *time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return nil
		}
	}
	if t.After(time.Now().Add(futureSkew)) {
		return nil
	}
	u := t.UTC()
	return &u
}

func parseUnixSeconds(raw string) *time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	secs, err := strconv.ParseInt(s, 10, 64)
	if err != nil || secs <= 0 {
		return nil
	}
	t := time.Unix(secs, 0).UTC()
	if t.After(time.Now().Add(futureSkew)) {
		return nil
	}
	return &t
}

func parseScanTime(rfc3339Raw, unixRaw string) *time.Time {
	if t := parseRFC3339(rfc3339Raw); t != nil {
		return t
	}
	return parseUnixSeconds(unixRaw)
}

func fromMetaTime(t metav1.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.Time.UTC()
	if u.After(time.Now().Add(futureSkew)) {
		return nil
	}
	return &u
}

func sanitizeMetaMap(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > 512 {
		return nil, &APIError{Kind: ErrKindMalformed, Code: "metadata_too_many_entries"}
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if len(k) == 0 || len(k) > 512 || len(v) > 16384 {
			continue
		}
		out[k] = v
	}
	return out, nil
}

func toObjectMetadata(raw metav1.ObjectMeta, kind, apiVersion string) (ObjectMetadata, error) {
	labels, err := sanitizeMetaMap(raw.Labels)
	if err != nil {
		return ObjectMetadata{}, err
	}
	annotations, err := sanitizeMetaMap(raw.Annotations)
	if err != nil {
		return ObjectMetadata{}, err
	}
	m := ObjectMetadata{
		UID: string(raw.UID), RV: raw.ResourceVersion, Namespace: raw.Namespace, Name: raw.Name,
		Kind: kind, APIVersion: apiVersion, Labels: labels, Annotations: annotations,
	}
	if t := fromMetaTime(raw.CreationTimestamp); t != nil {
		m.CreatedAt = t
	}
	if raw.DeletionTimestamp != nil {
		if t := fromMetaTime(*raw.DeletionTimestamp); t != nil {
			m.DeletedAt = t
		}
	}
	return m, nil
}

// Fingerprint detects metadata changes without trusting list-level versions.
func (m ObjectMetadata) Fingerprint() string {
	type fp struct {
		UID, RV, Namespace, Name string
		Created, Deleted         string
		Labels                   map[string]string
		Annotations              map[string]string
	}
	f := fp{UID: m.UID, RV: m.RV, Namespace: m.Namespace, Name: m.Name, Labels: m.Labels, Annotations: m.Annotations}
	if m.CreatedAt != nil {
		f.Created = m.CreatedAt.UTC().Format(time.RFC3339Nano)
	}
	if m.DeletedAt != nil {
		f.Deleted = m.DeletedAt.UTC().Format(time.RFC3339Nano)
	}
	raw, _ := json.Marshal(f)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func annotation(m ObjectMetadata, key string) string {
	if m.Annotations == nil {
		return ""
	}
	return strings.TrimSpace(m.Annotations["kubescape.io/"+key])
}

func label(m ObjectMetadata, key string) string {
	if m.Labels == nil {
		return ""
	}
	return strings.TrimSpace(m.Labels["kubescape.io/"+key])
}

// Object is the normalized contribution from one GET.
type Object struct {
	Spec              ResourceSpec
	Metadata          ObjectMetadata
	Summary           *domain.SummaryRecord
	ReportMeta        domain.ReportMetaRecord
	Report            domain.ImageReportRecord
	ReportValid       bool
	ComplianceSummary *domain.ComplianceSummaryRecord
	EvidenceScan      *domain.EvidenceScanRecord
}

func malformed(format string, args ...any) *APIError {
	return &APIError{Kind: ErrKindMalformed, Code: "malformed_response"}
}

func decodeError(err error) error {
	if err == nil {
		return nil
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return ae
	}
	return &APIError{Kind: ErrKindMalformed, Code: "malformed_response"}
}

func readObjectToken(dec *json.Decoder) (key string, closing bool, err error) {
	tok, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	if d, ok := tok.(json.Delim); ok && d == '}' {
		return "", true, nil
	}
	s, ok := tok.(string)
	if !ok {
		return "", false, malformed("expected object key")
	}
	return s, false, nil
}

func beginObject(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return malformed("expected object")
	}
	return nil
}

func skipValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if d != '{' && d != '[' {
		return malformed("unexpected delimiter")
	}
	return skipAfterOpen(dec, 1)
}

func skipAfterOpen(dec *json.Decoder, depth int) error {
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if dd, ok := tok.(json.Delim); ok {
			switch dd {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// DecodeEnvelope decodes one GET object for the expected source using the
// generated Kubescape Storage v1beta1 base types.
func DecodeEnvelope(body io.Reader, spec ResourceSpec) (*Object, error) {
	dec := json.NewDecoder(body)
	if err := beginObject(dec); err != nil {
		return nil, decodeError(err)
	}
	obj := &Object{Spec: spec}
	var hasMeta bool
	var apiVersion, kind string
	for {
		key, closing, err := readObjectToken(dec)
		if err != nil {
			return nil, decodeError(err)
		}
		if closing {
			break
		}
		switch key {
		case "apiVersion":
			if err := dec.Decode(&apiVersion); err != nil {
				return nil, decodeError(err)
			}
		case "kind":
			if err := dec.Decode(&kind); err != nil {
				return nil, decodeError(err)
			}
		case "metadata":
			var meta metav1.ObjectMeta
			if err := dec.Decode(&meta); err != nil {
				return nil, decodeError(err)
			}
			m, err := toObjectMetadata(meta, kind, apiVersion)
			if err != nil {
				return nil, err
			}
			obj.Metadata = m
			hasMeta = true
		case "spec":
			switch spec.Source {
			case SourceVMS:
				s, err := decodeVMSSpec(dec, obj.Metadata)
				if err != nil {
					return nil, decodeError(err)
				}
				obj.Summary = s
			case SourceVM:
				rm, rep, err := decodeVMSpec(dec, obj.Metadata)
				if err != nil {
					return nil, decodeError(err)
				}
				obj.ReportMeta = rm
				obj.Report = rep
				obj.ReportValid = rep.ReportValid
			case SourceWCSS:
				cs, err := decodeWCSSSpec(dec, obj.Metadata)
				if err != nil {
					return nil, decodeError(err)
				}
				obj.ComplianceSummary = cs
			case SourceWCS:
				es, err := decodeWCSSpecWCS(dec, obj.Metadata)
				if err != nil {
					return nil, decodeError(err)
				}
				obj.EvidenceScan = es
			default:
				if err := skipValue(dec); err != nil {
					return nil, decodeError(err)
				}
			}
		default:
			if err := skipValue(dec); err != nil {
				return nil, decodeError(err)
			}
		}
	}
	if !hasMeta {
		return nil, malformed("missing metadata")
	}
	obj.Metadata.Kind = kind
	obj.Metadata.APIVersion = apiVersion
	if obj.Metadata.Kind == "" {
		obj.Metadata.Kind = spec.Kind
	}

	meta := obj.Metadata
	switch spec.Source {
	case SourceVMS:
		if obj.Summary == nil {
			obj.Summary = buildSummaryFromMeta(meta)
			obj.Summary.SpecValid = false
			obj.Summary.ParseIssue = "missing_spec"
		}
		applySummaryMeta(obj.Summary, meta)
	case SourceVM:
		if obj.ReportMeta.Key == "" {
			obj.ReportMeta = buildReportMeta(meta, obj.Report.ReportTime)
		}
		obj.Report.Meta = obj.ReportMeta
		if !obj.Report.PayloadPresent && obj.Report.RejectReason == "" {
			obj.Report.RejectReason = "missing_spec"
		}
		obj.ReportValid = obj.Report.ReportValid
	case SourceWCSS:
		if obj.ComplianceSummary == nil {
			obj.ComplianceSummary = buildComplianceSummaryFromMeta(meta)
			obj.ComplianceSummary.SpecValid = false
			obj.ComplianceSummary.ParseIssue = "missing_spec"
		}
		applyComplianceMeta(obj.ComplianceSummary, meta)
	case SourceWCS:
		if obj.EvidenceScan == nil {
			obj.EvidenceScan = buildEvidenceFromMeta(meta)
			obj.EvidenceScan.SpecValid = false
			obj.EvidenceScan.ParseIssue = "missing_spec"
		}
		applyEvidenceMeta(obj.EvidenceScan, meta)
	}
	return obj, nil
}

func applySummaryMeta(s *domain.SummaryRecord, m ObjectMetadata) {
	s.Key = m.Namespace + "/" + m.Name
	s.UID, s.RV, s.StorageNamespace, s.Name = m.UID, m.RV, m.Namespace, m.Name
}

func applyComplianceMeta(s *domain.ComplianceSummaryRecord, m ObjectMetadata) {
	s.Key = m.Namespace + "/" + m.Name
	s.UID, s.RV, s.StorageNamespace, s.Name = m.UID, m.RV, m.Namespace, m.Name
}

func applyEvidenceMeta(s *domain.EvidenceScanRecord, m ObjectMetadata) {
	s.Key = m.Namespace + "/" + m.Name
	s.UID, s.RV, s.StorageNamespace, s.Name = m.UID, m.RV, m.Namespace, m.Name
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func buildSummaryFromMeta(m ObjectMetadata) *domain.SummaryRecord {
	return &domain.SummaryRecord{
		Key: m.Namespace + "/" + m.Name,
		UID: m.UID, RV: m.RV, StorageNamespace: m.Namespace, Name: m.Name,
		TargetKind:        label(m, "workload-kind"),
		TargetAPIGroup:    label(m, "workload-api-group"),
		TargetAPIVersion:  label(m, "workload-api-version"),
		TargetNamespace:   label(m, "workload-namespace"),
		TargetName:        label(m, "workload-name"),
		ContainerName:     firstNonEmpty(label(m, "workload-container-name"), annotation(m, "workload-container-name")),
		ContainerClass:    label(m, "container-class"),
		ImageIDAnnotation: annotation(m, "image-id"),
		ImageReference:    annotation(m, "image-tag"),
		Platform:          annotation(m, "resolved-platform"),
		ScanID:            annotation(m, "scan-id"),
		Status:            annotation(m, "status"),
		ToolVersion:       annotation(m, "tool-version"),
		ScanTime:          parseScanTime(annotation(m, "report-created-at"), annotation(m, "timestamp")),
	}
}

func decodeVMSSpec(dec *json.Decoder, meta ObjectMetadata) (*domain.SummaryRecord, error) {
	s := buildSummaryFromMeta(meta)
	type specWire struct {
		Severities         *storagev1beta1.SeveritySummary           `json:"severities"`
		VulnerabilitiesRef *storagev1beta1.VulnerabilitiesComponents `json:"vulnerabilitiesRef"`
	}
	var wire *specWire
	if err := dec.Decode(&wire); err != nil {
		s.SpecValid = false
		s.ParseIssue = "invalid_summary_schema"
		return s, nil
	}
	if wire == nil {
		s.SpecValid = false
		s.ParseIssue = "missing_spec"
		return s, nil
	}
	if wire.Severities == nil || wire.VulnerabilitiesRef == nil {
		s.SpecValid = false
		s.ParseIssue = "invalid_summary_schema"
		return s, nil
	}
	all := wire.VulnerabilitiesRef.All
	rel := wire.VulnerabilitiesRef.Relevant
	s.RefAll = domain.Reference{Kind: all.Kind, Namespace: all.Namespace, Name: all.Name}
	if rel != nil {
		s.RefRelevant = domain.Reference{Kind: rel.Kind, Namespace: rel.Namespace, Name: rel.Name}
	}
	s.SpecValid = true
	return s, nil
}

type rawMatchWire struct {
	Artifact               *storagev1beta1.GrypePackage           `json:"artifact"`
	RelatedVulnerabilities []storagev1beta1.VulnerabilityMetadata `json:"relatedVulnerabilities"`
	Vulnerability          *rawVulnerabilityWire                  `json:"vulnerability"`
}

type rawVulnerabilityWire struct {
	storagev1beta1.Vulnerability
	CVSS []rawCVSSWire `json:"cvss"`
}

type rawCVSSWire struct {
	Metrics *struct {
		BaseScore *float64 `json:"baseScore"`
	} `json:"metrics"`
	Version string `json:"version"`
	Vector  string `json:"vector"`
}

func decodeVMSpec(dec *json.Decoder, meta ObjectMetadata) (domain.ReportMetaRecord, domain.ImageReportRecord, error) {
	rm := buildReportMeta(meta, nil)
	rep := domain.ImageReportRecord{Meta: rm}
	tok, err := dec.Token()
	if err != nil {
		return rm, rep, err
	}
	if tok == nil {
		rep.RejectReason = "missing_spec"
		return rm, rep, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return rm, rep, malformed("spec must be an object")
	}
	var reportCreatedAt *time.Time
	var toolName, toolVersion string
	var withRelevancy bool
	payloadPresent := false
	payloadInvalid := false
	metadataInvalid := false
	matchesPresent := false
	matchesNull := false
	descriptorPresent, distroPresent, sourcePresent := false, false, false
	for {
		key, closing, err := readObjectToken(dec)
		if err != nil {
			return rm, rep, err
		}
		if closing {
			break
		}
		switch key {
		case "metadata":
			var sm storagev1beta1.VulnerabilityManifestMeta
			if err := dec.Decode(&sm); err != nil {
				metadataInvalid = true
				continue
			}
			withRelevancy = sm.WithRelevancy
			reportCreatedAt = fromMetaTime(sm.Report.CreatedAt)
			toolName, toolVersion = sm.Tool.Name, sm.Tool.Version
		case "payload":
			tok, err := dec.Token()
			if err != nil {
				return rm, rep, err
			}
			if tok == nil {
				payloadPresent = false
				continue
			}
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				payloadInvalid = true
				if err := skipValueAlreadyOpen(tok, dec); err != nil {
					return rm, rep, err
				}
				continue
			}
			payloadPresent = true
			for {
				pk, pclosing, err := readObjectToken(dec)
				if err != nil {
					return rm, rep, err
				}
				if pclosing {
					break
				}
				switch pk {
				case "descriptor":
					if err := checkObjectPresent(dec); err != nil {
						return rm, rep, err
					}
					descriptorPresent = true
				case "distro":
					var d *storagev1beta1.Distribution
					if err := dec.Decode(&d); err != nil || d == nil {
						payloadInvalid = true
						continue
					}
					distroPresent = true
					rep.Distro = strings.TrimSpace(strings.TrimSpace(d.Name + " " + d.Version))
				case "source":
					if err := checkObjectPresent(dec); err != nil {
						return rm, rep, err
					}
					sourcePresent = true
				case "matches":
					matchesPresent, matchesNull, payloadInvalid, err = decodeMatches(dec, &rep, payloadInvalid)
					if err != nil {
						return rm, rep, err
					}
				case "ignoredMatches":
					tok, err := dec.Token()
					if err != nil {
						return rm, rep, err
					}
					if tok == nil {
						continue
					}
					if d, ok := tok.(json.Delim); !ok || d != '[' {
						payloadInvalid = true
						if err := skipValueAlreadyOpen(tok, dec); err != nil {
							return rm, rep, err
						}
						continue
					}
					for dec.More() {
						if err := skipValue(dec); err != nil {
							return rm, rep, err
						}
						rep.IgnoredCount++
					}
					closing, err := dec.Token()
					if err != nil {
						return rm, rep, err
					}
					if d, ok := closing.(json.Delim); !ok || d != ']' {
						return rm, rep, malformed("ignoredMatches array malformed")
					}
				default:
					if err := skipValue(dec); err != nil {
						return rm, rep, err
					}
				}
			}
		default:
			if err := skipValue(dec); err != nil {
				return rm, rep, err
			}
		}
	}
	scanTime := reportCreatedAt
	if scanTime == nil {
		scanTime = parseScanTime(annotation(meta, "report-created-at"), annotation(meta, "timestamp"))
	}
	rebuilt := buildReportMetaWithTime(meta, reportCreatedAt, scanTime)
	rep.ReportTime = reportCreatedAt
	rep.Meta = rebuilt
	rep.WithRelevancy = withRelevancy
	rep.Tool = strings.TrimSpace(toolName + " " + toolVersion)
	rep.PayloadPresent = payloadPresent
	switch {
	case metadataInvalid || payloadInvalid:
		rep.ReportValid = false
		rep.RejectReason = "invalid_payload_schema"
	case !payloadPresent:
		rep.ReportValid = false
		rep.RejectReason = "payload_missing"
	case matchesNull:
		rep.ReportValid = false
		rep.RejectReason = "null_matches_unsupported"
	case !matchesPresent || !descriptorPresent || !distroPresent || !sourcePresent:
		rep.ReportValid = false
		rep.RejectReason = "incomplete_report"
	default:
		rep.ReportValid = true
	}
	rm = rebuilt
	return rm, rep, nil
}

func skipValueAlreadyOpen(tok json.Token, dec *json.Decoder) error {
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if d != '{' && d != '[' {
		return malformed("unexpected delimiter")
	}
	return skipAfterOpen(dec, 1)
}

// checkObjectPresent requires a non-null JSON object and consumes it without
// retaining its contents.
func checkObjectPresent(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return malformed("null object")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return malformed("expected object")
	}
	return skipAfterOpen(dec, 1)
}

func decodeMatches(dec *json.Decoder, rep *domain.ImageReportRecord, payloadInvalid bool) (present, isNull, invalid bool, err error) {
	tok, err := dec.Token()
	if err != nil {
		return false, false, payloadInvalid, err
	}
	if tok == nil {
		return false, true, payloadInvalid, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return false, false, true, nil
	}
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			// Syntax errors and truncation invalidate the whole document.
			return false, false, true, err
		}
		var wire rawMatchWire
		if err := json.Unmarshal(raw, &wire); err != nil {
			// A complete document with an individually invalid match may be
			// retained as partial with the omitted count recorded.
			rep.Partial = true
			rep.OmittedMatches++
			continue
		}
		if wire.Artifact == nil || wire.Vulnerability == nil {
			rep.Partial = true
			rep.OmittedMatches++
			continue
		}
		rep.Matches = append(rep.Matches, toRawMatchGenerated(wire))
	}
	closing, err := dec.Token()
	if err != nil {
		return false, false, payloadInvalid, err
	}
	if d, ok := closing.(json.Delim); !ok || d != ']' {
		return false, false, true, nil
	}
	return true, false, payloadInvalid, nil
}

func toRawMatchGenerated(w rawMatchWire) domain.RawMatch {
	v := w.Vulnerability
	out := domain.RawMatch{
		VulnID:       strings.TrimSpace(v.ID),
		DataSource:   v.DataSource,
		Description:  stringPtrVal(v.Description),
		SeverityRaw:  stringPtrVal(v.Severity),
		Namespace:    stringPtrVal(v.Namespace),
		URLs:         append([]string(nil), v.URLs...),
		ArtifactName: w.Artifact.Name,
		ArtifactType: w.Artifact.Type,
		ArtifactVer:  w.Artifact.Version,
		PURL:         w.Artifact.PURL,
		FixState:     v.Fix.State,
		FixVersions:  append([]string(nil), v.Fix.Versions...),
	}
	for _, l := range w.Artifact.Locations {
		if l.Path != "" {
			out.Locations = append(out.Locations, l.Path)
		}
	}
	for _, r := range w.RelatedVulnerabilities {
		if r.ID != "" {
			out.RelatedIDs = append(out.RelatedIDs, r.ID)
		}
	}
	for _, c := range v.CVSS {
		cv := domain.RawCVSS{Version: c.Version, Vector: c.Vector}
		if c.Metrics != nil && c.Metrics.BaseScore != nil {
			cv.BaseScore = *c.Metrics.BaseScore
			cv.HasScore = true
		}
		out.CVSS = append(out.CVSS, cv)
	}
	return out
}

func stringPtrVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func buildReportMeta(meta ObjectMetadata, reportTime *time.Time) domain.ReportMetaRecord {
	scanTime := parseScanTime(annotation(meta, "report-created-at"), annotation(meta, "timestamp"))
	return buildReportMetaWithTime(meta, reportTime, scanTime)
}

func buildReportMetaWithTime(meta ObjectMetadata, reportTime, scanTime *time.Time) domain.ReportMetaRecord {
	ctx := label(meta, "context")
	if ctx == "" {
		ctx = annotation(meta, "context")
	}
	filtered := ctx != "" && !strings.EqualFold(ctx, "non-filtered")
	return domain.ReportMetaRecord{
		Key:               meta.Namespace + "/" + meta.Name,
		UID:               meta.UID,
		RV:                meta.RV,
		StorageNamespace:  meta.Namespace,
		Name:              meta.Name,
		ImageIDAnnotation: annotation(meta, "image-id"),
		ImageTag:          annotation(meta, "image-tag"),
		Platform:          annotation(meta, "resolved-platform"),
		ScanID:            annotation(meta, "scan-id"),
		Status:            annotation(meta, "status"),
		ToolVersion:       annotation(meta, "tool-version"),
		Context:           ctx,
		Filtered:          filtered,
		ScanTime:          scanTime,
	}
}

func decodeWCSSSpec(dec *json.Decoder, meta ObjectMetadata) (*domain.ComplianceSummaryRecord, error) {
	s := buildComplianceSummaryFromMeta(meta)
	type specWire struct {
		Controls   *map[string]storagev1beta1.ScannedControlSummary           `json:"controls"`
		Severities *storagev1beta1.WorkloadConfigurationScanSeveritiesSummary `json:"severities"`
	}
	var wire *specWire
	if err := dec.Decode(&wire); err != nil {
		s.SpecValid = false
		s.ParseIssue = "invalid_spec_schema"
		return s, nil
	}
	if wire == nil {
		s.SpecValid = false
		s.ParseIssue = "missing_spec"
		return s, nil
	}
	if wire.Severities == nil || wire.Controls == nil {
		s.SpecValid = false
		s.ParseIssue = "invalid_spec_schema"
		return s, nil
	}
	s.SpecValid = true
	keys := make([]string, 0, len(*wire.Controls))
	for k := range *wire.Controls {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, controlKey := range keys {
		value := (*wire.Controls)[controlKey]
		if value.ControlID != "" && value.ControlID != controlKey {
			s.SpecValid = false
			s.ParseIssue = "control_id_conflict"
			continue
		}
		sf := value.Severity.ScoreFactor
		s.Controls = append(s.Controls, domain.RawControlEvaluation{
			ControlID:   controlKey,
			Severity:    value.Severity.Severity,
			ScoreFactor: &sf,
			Status:      value.Status.Status,
			SubStatus:   value.Status.SubStatus,
		})
	}
	return s, nil
}

func buildComplianceSummaryFromMeta(meta ObjectMetadata) *domain.ComplianceSummaryRecord {
	return &domain.ComplianceSummaryRecord{
		Key: meta.Namespace + "/" + meta.Name, UID: meta.UID, RV: meta.RV,
		StorageNamespace: meta.Namespace, Name: meta.Name,
		TargetKind:       label(meta, "workload-kind"),
		TargetAPIGroup:   label(meta, "workload-api-group"),
		TargetAPIVersion: label(meta, "workload-api-version"),
		TargetNamespace:  label(meta, "workload-namespace"),
		TargetName:       label(meta, "workload-name"),
		ScanID:           annotation(meta, "scan-id"),
		ScanTime:         parseScanTime(annotation(meta, "report-created-at"), annotation(meta, "timestamp")),
	}
}

func buildEvidenceFromMeta(meta ObjectMetadata) *domain.EvidenceScanRecord {
	return &domain.EvidenceScanRecord{
		Key: meta.Namespace + "/" + meta.Name, UID: meta.UID, RV: meta.RV,
		StorageNamespace: meta.Namespace, Name: meta.Name,
		TargetKind:       label(meta, "workload-kind"),
		TargetAPIGroup:   label(meta, "workload-api-group"),
		TargetAPIVersion: label(meta, "workload-api-version"),
		TargetNamespace:  label(meta, "workload-namespace"),
		TargetName:       label(meta, "workload-name"),
		ScanID:           annotation(meta, "scan-id"),
		ScanTime:         parseScanTime(annotation(meta, "report-created-at"), annotation(meta, "timestamp")),
	}
}

func decodeWCSSpecWCS(dec *json.Decoder, meta ObjectMetadata) (*domain.EvidenceScanRecord, error) {
	s := buildEvidenceFromMeta(meta)
	// Only selected fields are decoded. Producer-specific rule configuration
	// payloads are outside the reviewed contract and may carry values that do
	// not match the OpenAPI byte-format hint.
	type ruleWire struct {
		Name   string                    `json:"name"`
		Status storagev1beta1.RuleStatus `json:"status"`
		Paths  []storagev1beta1.RulePath `json:"paths"`
	}
	type controlWire struct {
		ControlID string     `json:"controlID"`
		Rules     []ruleWire `json:"rules"`
	}
	type specWire struct {
		Controls *map[string]controlWire                       `json:"controls"`
		Metadata *storagev1beta1.WorkloadConfigurationScanMeta `json:"metadata"`
	}
	var wire *specWire
	if err := dec.Decode(&wire); err != nil {
		s.SpecValid = false
		s.ParseIssue = "invalid_spec_schema"
		return s, nil
	}
	if wire == nil {
		s.SpecValid = false
		s.ParseIssue = "missing_spec"
		return s, nil
	}
	if wire.Metadata != nil {
		if t := fromMetaTime(wire.Metadata.Report.CreatedAt); t != nil && s.ScanTime == nil {
			s.ScanTime = t
		}
	}
	if wire.Controls == nil {
		s.SpecValid = false
		s.ParseIssue = "invalid_controls_schema"
		return s, nil
	}
	s.SpecValid = true
	keys := make([]string, 0, len(*wire.Controls))
	for k := range *wire.Controls {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, controlKey := range keys {
		value := (*wire.Controls)[controlKey]
		if value.ControlID != "" && value.ControlID != controlKey {
			s.SpecValid = false
			s.ParseIssue = "control_id_conflict"
			continue
		}
		ctrl := domain.RawControlEvidence{ControlID: controlKey}
		for _, r := range value.Rules {
			rule := domain.RawRuleEvidence{RuleName: r.Name, Status: r.Status.Status}
			for _, p := range r.Paths {
				rule.Paths = append(rule.Paths, domain.RawPathEvidence{
					FailedPath: p.FailedPath,
					FixPath:    p.FixPath,
					FixValue:   p.FixPathValue,
					FixCommand: p.FixCommand,
				})
			}
			ctrl.Rules = append(ctrl.Rules, rule)
		}
		s.Controls = append(s.Controls, ctrl)
	}
	return s, nil
}

// ValidateIdentity verifies that the returned object matches the requested
// inventory identity and version.
func ValidateIdentity(obj *Object, expectedUID, expectedRV, namespace, name string) error {
	if obj == nil {
		return &APIError{Kind: ErrKindMalformed, Code: "empty_object"}
	}
	m := obj.Metadata
	if m.Name != name || m.Namespace != namespace || (expectedUID != "" && m.UID != expectedUID) || (expectedRV != "" && m.RV != expectedRV) {
		return &APIError{Kind: ErrKindConflict, Code: "object_version_mismatch"}
	}
	return nil
}

// SummaryFromMetadata builds a placeholder or recovered summary record from
// inventory metadata when the object payload is not loaded.
func SummaryFromMetadata(m ObjectMetadata) *domain.SummaryRecord {
	return buildSummaryFromMeta(m)
}

// ComplianceSummaryFromMetadata builds a compliance summary placeholder from
// inventory metadata when the object payload is not loaded.
func ComplianceSummaryFromMetadata(m ObjectMetadata) *domain.ComplianceSummaryRecord {
	return buildComplianceSummaryFromMeta(m)
}

// EvidenceScanFromMetadata builds an evidence scan placeholder from inventory
// metadata when the object payload is not loaded.
func EvidenceScanFromMetadata(m ObjectMetadata) *domain.EvidenceScanRecord {
	return buildEvidenceFromMeta(m)
}

// ReportMetaFromMetadata builds report inventory metadata without a payload.
func ReportMetaFromMetadata(m ObjectMetadata) domain.ReportMetaRecord {
	return buildReportMeta(m, nil)
}
