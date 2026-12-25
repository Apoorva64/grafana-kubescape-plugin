package domain

import (
	"math"
	"sort"
	"strings"
	"time"
)

// CatalogView is the immutable slice of the pinned catalog needed for
// compliance scoring and contextual definitions.
type CatalogView struct {
	Revision    string
	Frameworks  []FrameworkDefinition
	Controls    map[string]ControlDefinition
	AllControls []string
}

type FrameworkDefinition struct {
	ID           string
	Name         string
	Controls     []string
	ControlNames map[string]string
}

type ControlDefinition struct {
	ID           string
	Name         string
	Description  string
	Remediation  string
	References   []string
	FrameworkIDs []string
}

// RawControlEvaluation is one producer control entry from a WCSS object.
type RawControlEvaluation struct {
	ControlID   string
	Severity    string
	ScoreFactor *float64
	Status      string
	SubStatus   string
}

// ComplianceSummaryRecord is a normalized WCSS object from the adapter.
type ComplianceSummaryRecord struct {
	Key              string
	UID              string
	RV               string
	StorageNamespace string
	Name             string
	TargetKind       string
	TargetAPIGroup   string
	TargetAPIVersion string
	TargetNamespace  string
	TargetName       string
	TargetUID        string
	ScanTime         *time.Time
	ScanID           string
	SpecValid        bool
	ParseIssue       string
	Controls         []RawControlEvaluation
}

type RawPathEvidence struct {
	FailedPath string
	FixPath    string
	FixValue   string
	FixCommand string
}

type RawRuleEvidence struct {
	RuleName string
	Status   string
	Paths    []RawPathEvidence
}

type RawControlEvidence struct {
	ControlID string
	Rules     []RawRuleEvidence
}

// EvidenceScanRecord is a normalized WCS object from the adapter.
type EvidenceScanRecord struct {
	Key              string
	UID              string
	RV               string
	StorageNamespace string
	Name             string
	TargetKind       string
	TargetAPIGroup   string
	TargetAPIVersion string
	TargetNamespace  string
	TargetName       string
	TargetUID        string
	ScanTime         *time.Time
	ScanID           string
	SpecValid        bool
	ParseIssue       string
	Controls         []RawControlEvidence
}

type ComplianceInput struct {
	ClusterID           string
	Summaries           []ComplianceSummaryRecord
	SummaryErrors       map[string]string
	EvidenceScans       []EvidenceScanRecord
	EvidenceDisabled    bool
	EvidenceForbidden   bool
	EvidenceUnavailable bool
	Catalog             CatalogView
}

type EvidenceItem struct {
	ID         string
	RuleName   *string
	FailedPath *string
	FixPath    *string
	Guidance   *string
	Source     string
	Withheld   bool
}

type EvaluationRecord struct {
	ID            string
	ControlID     string
	ResourceID    string
	Target        Target
	Status        EvaluationResult
	SubStatus     string
	Severity      Severity
	ScanTime      *time.Time
	SourceKey     string
	EvidenceState EvidenceState
	Evidence      []EvidenceItem
}

type ComplianceData struct {
	ClusterID       string
	Evaluations     []EvaluationRecord
	EvaluationIndex map[string]int
	Resources       map[string]Target
	Catalog         CatalogView
	Unattributed    int
	Quarantined     int
	UnknownControls map[string]bool
}

// EvalCounts aggregates evaluation outcomes for a control or resource.
type EvalCounts struct {
	Passed   int
	Failed   int
	Skipped  int
	Excepted int
	Other    int
	Total    int
}

func (c *EvalCounts) Add(r EvaluationResult) {
	c.Total++
	switch r {
	case EvaluationPassed:
		c.Passed++
	case EvaluationFailed:
		c.Failed++
	case EvaluationSkipped:
		c.Skipped++
	case EvaluationExcepted:
		c.Excepted++
	default:
		c.Other++
	}
}

func (c EvalCounts) Result() Result {
	switch {
	case c.Failed > 0:
		return ResultFailed
	case c.Other > 0:
		return ResultIndeterminate
	case c.Passed > 0:
		return ResultPassed
	case c.Excepted > 0:
		return ResultExcepted
	case c.Skipped > 0:
		return ResultSkipped
	default:
		return ResultNoData
	}
}

func (c EvalCounts) Evaluated() int { return c.Passed + c.Failed }

// ObservedScore is the per-control observed compliance score, or nil.
func (c EvalCounts) ObservedScore() *float64 {
	ev := c.Evaluated()
	if ev == 0 {
		return nil
	}
	return FloatPtr(Round2(100 * float64(c.Passed) / float64(ev)))
}

func NormalizeEvaluationResult(raw string) EvaluationResult {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "passed", "pass", "success", "succeeded":
		return EvaluationPassed
	case "failed", "fail", "failure":
		return EvaluationFailed
	case "skipped", "skip":
		return EvaluationSkipped
	case "excepted", "exception", "excluded":
		return EvaluationExcepted
	default:
		return EvaluationOther
	}
}

// ScoreResult mirrors the API Score with internal exact values.
type ScoreResult struct {
	ScoreSource            string
	ObservedScore          *float64
	UpstreamScore          *float64
	FullyPassedPercent     *float64
	CatalogControls        *int
	ObservedControls       int
	EvaluatedControls      int
	FullyPassedControls    int
	FailedControls         int
	SkippedOnlyControls    int
	NoDataControls         int
	UnscoredControls       int
	FailedEvaluations      int
	FailedResources        int
	ControlCoveragePercent *float64
}

// ComputeScore implements §8.3. selected is the control population (framework
// membership or observed IDs). countsByControl may contain evaluations outside
// selected, which are ignored. failedResources is the count of distinct
// resources with at least one failed evaluation among selected controls.
func ComputeScore(selected []string, countsByControl map[string]EvalCounts, catalogControls *int, scoreSource string, failedResources int) ScoreResult {
	res := ScoreResult{
		ScoreSource:     scoreSource,
		CatalogControls: catalogControls,
		FailedResources: failedResources,
	}
	selected = uniqueStrings(selected)
	seen := make(map[string]bool, len(selected))
	var sumFractions float64
	evaluated := 0
	fullyPassed := 0
	for _, id := range selected {
		if seen[id] {
			continue
		}
		seen[id] = true
		c, ok := countsByControl[id]
		if !ok {
			c = EvalCounts{}
		}
		if c.Total > 0 {
			res.ObservedControls++
		}
		ev := c.Evaluated()
		if ev > 0 {
			evaluated++
			sumFractions += float64(c.Passed) / float64(ev)
			if c.Failed == 0 {
				fullyPassed++
			}
		} else {
			res.UnscoredControls++
			switch c.Result() {
			case ResultSkipped:
				res.SkippedOnlyControls++
			case ResultNoData:
				res.NoDataControls++
			}
		}
		if c.Failed > 0 {
			res.FailedControls++
		}
		res.FailedEvaluations += c.Failed
	}
	res.EvaluatedControls = evaluated
	res.FullyPassedControls = fullyPassed
	if evaluated > 0 {
		res.ObservedScore = FloatPtr(Round2(100 * sumFractions / float64(evaluated)))
		res.FullyPassedPercent = FloatPtr(Round2(100 * float64(fullyPassed) / float64(evaluated)))
	}
	if catalogControls != nil && *catalogControls > 0 {
		res.ControlCoveragePercent = FloatPtr(Round2(100 * float64(evaluated) / float64(*catalogControls)))
	}
	return res
}

// Round2 rounds half away from zero to two decimal places.
func Round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

// RoundPercent rounds to at most two decimals and clamps to [0,100].
func RoundPercent(v float64) float64 {
	if v < 0 {
		v = 0
	}
	if v > 100 {
		v = 100
	}
	return Round2(v)
}

func targetFromLabels(clusterID, kind, apiGroup, apiVersion, ns, name, uid string) (Target, bool) {
	kind = NormalizeKind(kind)
	name = strings.TrimSpace(name)
	if kind == "" || name == "" {
		return Target{}, false
	}
	clusterScoped := IsClusterScopedKind(kind)
	ns = strings.TrimSpace(ns)
	if clusterScoped {
		ns = ""
	} else if ns == "" {
		return Target{}, false
	}
	t := Target{
		ClusterID:     clusterID,
		APIGroup:      strings.TrimSpace(apiGroup),
		Kind:          kind,
		Namespace:     ns,
		Name:          name,
		APIVersion:    strings.TrimSpace(apiVersion),
		UID:           strings.TrimSpace(uid),
		ClusterScoped: clusterScoped,
	}
	t.ID = t.ResourceID()
	return t, true
}

func strPtrNonEmpty(s string, max int) *string {
	s, _ = SanitizeText(s, max)
	if s == "" {
		return nil
	}
	return &s
}

// BuildComplianceSnapshot selects one current evaluation per resource+control
// and joins sanitized WCS evidence by trusted target identity and generation.
func BuildComplianceSnapshot(in ComplianceInput) ComplianceData {
	data := ComplianceData{
		ClusterID:       in.ClusterID,
		EvaluationIndex: map[string]int{},
		Resources:       map[string]Target{},
		Catalog:         in.Catalog,
		UnknownControls: map[string]bool{},
	}
	knownControls := map[string]bool{}
	for _, f := range in.Catalog.Frameworks {
		for _, id := range f.Controls {
			knownControls[id] = true
		}
	}
	for id := range in.Catalog.Controls {
		knownControls[id] = true
	}

	// Evidence index by canonical resource key, then by target identity.
	wcsByTarget := map[string][]EvidenceScanRecord{}
	for _, e := range in.EvidenceScans {
		t, ok := targetFromLabels(in.ClusterID, e.TargetKind, e.TargetAPIGroup, e.TargetAPIVersion, e.TargetNamespace, e.TargetName, e.TargetUID)
		if !ok {
			continue
		}
		wcsByTarget[t.Key()] = append(wcsByTarget[t.Key()], e)
	}
	for k := range wcsByTarget {
		sort.SliceStable(wcsByTarget[k], func(i, j int) bool {
			return wcsByTarget[k][i].Key < wcsByTarget[k][j].Key
		})
	}

	type candidate struct {
		rec EvaluationRecord
	}
	cands := map[string]candidate{}
	order := []string{}

	summaries := append([]ComplianceSummaryRecord(nil), in.Summaries...)
	sort.SliceStable(summaries, func(i, j int) bool { return summaries[i].Key < summaries[j].Key })
	for _, s := range summaries {
		if errMsg := in.SummaryErrors[s.Key]; errMsg != "" {
			data.Quarantined++
			continue
		}
		t, ok := targetFromLabels(in.ClusterID, s.TargetKind, s.TargetAPIGroup, s.TargetAPIVersion, s.TargetNamespace, s.TargetName, s.TargetUID)
		if !ok {
			data.Unattributed++
			continue
		}
		if !s.SpecValid {
			data.Quarantined++
			continue
		}
		data.Resources[t.ID] = t
		seenControl := map[string]bool{}
		for _, ctrl := range s.Controls {
			cid := strings.TrimSpace(ctrl.ControlID)
			if cid == "" || !ValidID(cid) {
				continue
			}
			// Reject conflicting key/ID handled by decoder; dedupe repeated entries.
			if seenControl[cid] {
				continue
			}
			seenControl[cid] = true
			res := NormalizeEvaluationResult(ctrl.Status)
			severity := NormalizeSeverity(ctrl.Severity)
			evalID := OpaqueID("eval_", strings.Join([]string{"evaluation", in.ClusterID, t.Key(), cid}, "|"))
			rec := EvaluationRecord{
				ID:         evalID,
				ControlID:  cid,
				ResourceID: t.ID,
				Target:     t,
				Status:     res,
				SubStatus:  sanitizeSubStatus(ctrl.SubStatus),
				Severity:   severity,
				ScanTime:   TimePtrPtr(s.ScanTime),
				SourceKey:  s.Key,
			}
			if !knownControls[cid] {
				data.UnknownControls[cid] = true
			}
			key := t.Key() + "|" + cid
			existing, exists := cands[key]
			if !exists {
				cands[key] = candidate{rec: rec}
				order = append(order, key)
				continue
			}
			replace := newerEvaluation(rec, existing.rec)
			if replace {
				if sameEvaluationTime(rec.ScanTime, existing.rec.ScanTime) && rec.Status != existing.rec.Status {
					rec.Status = EvaluationOther
					rec.SubStatus = "conflicting"
					rec.EvidenceState = EvidenceUnavailable
				}
				cands[key] = candidate{rec: rec}
			} else if sameEvaluationTime(rec.ScanTime, existing.rec.ScanTime) && rec.Status != existing.rec.Status {
				c := existing
				c.rec.Status = EvaluationOther
				c.rec.SubStatus = "conflicting"
				c.rec.EvidenceState = EvidenceUnavailable
				cands[key] = c
			}
		}
	}

	sort.Strings(order)
	for _, key := range order {
		rec := cands[key].rec
		// Evidence only matters for failed evaluations; non-failed rows report
		// a neutral state based on feature availability.
		if rec.Status != EvaluationFailed {
			if in.EvidenceDisabled {
				rec.EvidenceState = EvidenceDisabled
			} else {
				rec.EvidenceState = EvidenceReady
			}
			data.EvaluationIndex[rec.ID] = len(data.Evaluations)
			data.Evaluations = append(data.Evaluations, rec)
			continue
		}
		resolveEvidence(in, &rec, wcsByTarget[rec.Target.Key()])
		data.EvaluationIndex[rec.ID] = len(data.Evaluations)
		data.Evaluations = append(data.Evaluations, rec)
	}
	return data
}

func sanitizeSubStatus(raw string) string {
	s, _ := SanitizeText(raw, 512)
	return s
}

func sameEvaluationTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.UTC().Equal(b.UTC())
}

func newerEvaluation(a, b EvaluationRecord) bool {
	if a.ScanTime != nil && b.ScanTime != nil {
		if !a.ScanTime.Equal(*b.ScanTime) {
			return a.ScanTime.After(*b.ScanTime)
		}
	}
	if a.ScanTime != nil && b.ScanTime == nil {
		return true
	}
	if a.ScanTime == nil && b.ScanTime != nil {
		return false
	}
	return a.SourceKey < b.SourceKey
}

func resolveEvidence(in ComplianceInput, rec *EvaluationRecord, candidates []EvidenceScanRecord) {
	def, ok := in.Catalog.Controls[rec.ControlID]
	if !ok || strings.TrimSpace(def.Remediation) == "" {
		def = ControlDefinition{}
	}
	catalogGuidance := func() []EvidenceItem {
		if strings.TrimSpace(def.Remediation) == "" {
			return nil
		}
		g, _ := SanitizeText(def.Remediation, 4096)
		if g == "" {
			return nil
		}
		id := OpaqueID("ev_", strings.Join([]string{"evidence", rec.ID, "catalog", "0"}, "|"))
		return []EvidenceItem{{ID: id, Guidance: &g, Source: "catalog"}}
	}
	if in.EvidenceDisabled {
		rec.EvidenceState = EvidenceDisabled
		rec.Evidence = catalogGuidance()
		return
	}
	if in.EvidenceForbidden {
		rec.EvidenceState = EvidenceUnavailable
		rec.Evidence = catalogGuidance()
		return
	}
	if len(candidates) == 0 {
		if in.EvidenceUnavailable {
			rec.EvidenceState = EvidenceUnavailable
		} else {
			rec.EvidenceState = EvidencePending
		}
		rec.Evidence = catalogGuidance()
		return
	}
	// Find a candidate tied to the same observation generation.
	var matching []EvidenceScanRecord
	for _, c := range candidates {
		if c.ScanTime != nil && rec.ScanTime != nil && c.ScanTime.UTC().Equal(rec.ScanTime.UTC()) {
			matching = append(matching, c)
		}
	}
	if len(matching) == 0 {
		// If neither side carries a usable generation time, only a single
		// candidate object can be tied without ambiguity.
		for _, c := range candidates {
			if c.ScanTime == nil || rec.ScanTime == nil {
				matching = append(matching, c)
			}
		}
	}
	if len(matching) > 1 {
		// RBAC scans can produce an extra WCS for the same workload identity.
		// Prefer the object whose storage key matches the selected WCSS summary;
		// otherwise keep the ambiguity withheld.
		var sameSource []EvidenceScanRecord
		for _, c := range matching {
			if c.Key == rec.SourceKey {
				sameSource = append(sameSource, c)
			}
		}
		if len(sameSource) == 1 {
			matching = sameSource
		}
	}
	if len(matching) != 1 {
		rec.EvidenceState = EvidenceWithheld
		id := OpaqueID("ev_", strings.Join([]string{"evidence", rec.ID, "withheld"}, "|"))
		rec.Evidence = append([]EvidenceItem{{ID: id, Source: "scan", Withheld: true}}, catalogGuidance()...)
		return
	}
	wcs := matching[0]
	if !wcs.SpecValid || wcs.ParseIssue != "" {
		rec.EvidenceState = EvidenceUnavailable
		rec.Evidence = catalogGuidance()
		return
	}
	var ctrl *RawControlEvidence
	for i := range wcs.Controls {
		if wcs.Controls[i].ControlID == rec.ControlID {
			ctrl = &wcs.Controls[i]
			break
		}
	}
	if ctrl == nil {
		rec.EvidenceState = EvidenceUnavailable
		rec.Evidence = catalogGuidance()
		return
	}
	items, hadUnsafe := sanitizeEvidenceRules(rec.ID, ctrl.Rules, def.Remediation)
	if len(items) > 0 {
		rec.EvidenceState = EvidenceReady
		rec.Evidence = items
		return
	}
	if hadUnsafe {
		rec.EvidenceState = EvidenceWithheld
		id := OpaqueID("ev_", strings.Join([]string{"evidence", rec.ID, "withheld"}, "|"))
		rec.Evidence = append([]EvidenceItem{{ID: id, Source: "scan", Withheld: true}}, catalogGuidance()...)
		return
	}
	rec.EvidenceState = EvidenceUnavailable
	rec.Evidence = catalogGuidance()
}

func sanitizeEvidenceRules(evalID string, rules []RawRuleEvidence, remediation string) ([]EvidenceItem, bool) {
	type itemKey struct {
		rule, failed, fix string
	}
	seen := map[itemKey]bool{}
	var items []EvidenceItem
	hadUnsafe := false
	guidanceText, _ := SanitizeText(remediation, 4096)
	var guidance *string
	if guidanceText != "" {
		guidance = &guidanceText
	}
	addItem := func(ruleName, failed, fix string) {
		k := itemKey{rule: ruleName, failed: failed, fix: fix}
		if seen[k] {
			return
		}
		seen[k] = true
		items = append(items, EvidenceItem{
			ID:         evidenceItemID(evalID, k.rule, k.failed, k.fix),
			RuleName:   strPtrNonEmpty(ruleName, 512),
			FailedPath: strPtrNonEmpty(failed, 512),
			FixPath:    strPtrNonEmpty(fix, 512),
			Guidance:   guidance,
			Source:     "scan",
		})
	}
	sortedRules := append([]RawRuleEvidence(nil), rules...)
	sort.SliceStable(sortedRules, func(i, j int) bool { return sortedRules[i].RuleName < sortedRules[j].RuleName })
	for _, rule := range sortedRules {
		rawRuleName := strings.TrimSpace(rule.RuleName)
		ruleName, ruleOK := SafeRuleName(rule.RuleName)
		if !ruleOK {
			if rawRuleName != "" {
				hadUnsafe = true
			}
			ruleName = ""
		}
		hasPathData := false
		for _, p := range rule.Paths {
			failedRaw := strings.TrimSpace(p.FailedPath)
			fixRaw := strings.TrimSpace(p.FixPath)
			fixValue := strings.TrimSpace(p.FixValue)
			fixCommand := strings.TrimSpace(p.FixCommand)
			if failedRaw == "" && fixRaw == "" && fixValue == "" && fixCommand == "" {
				continue
			}
			hasPathData = true
			fp, fpOK := SanitizeFieldPath(p.FailedPath)
			if failedRaw != "" && !fpOK {
				hadUnsafe = true
			}
			fx, fxOK := SanitizeFieldPath(p.FixPath)
			if fixRaw != "" && !fxOK {
				hadUnsafe = true
			}
			if !fpOK && !fxOK {
				if fixValue != "" || fixCommand != "" {
					hadUnsafe = true
				}
				continue
			}
			if ruleName == "" {
				hadUnsafe = true
				continue
			}
			addItem(ruleName, fp, fx)
		}
		if !hasPathData {
			// Some producers emit failed rules without path details. Keep the
			// safe rule name and catalog guidance visible instead of dropping
			// the whole evidence record.
			if ruleName != "" {
				addItem(ruleName, "", "")
			} else if rawRuleName != "" {
				hadUnsafe = true
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, hadUnsafe
}

func evidenceItemID(evalID, rule, failed, fix string) string {
	return OpaqueID("ev_", strings.Join([]string{"evidence", evalID, rule, failed, fix}, "|"))
}
