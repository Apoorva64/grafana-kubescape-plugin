package query

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
	"github.com/myorg/backend/pkg/telemetry"
)

type evalModel struct {
	rec    domain.EvaluationRecord
	target dto.Target
	resID  string
}

type complianceBase struct {
	snap        *store.ComplianceSnapshot
	scope       *policy.Scope
	inv         Inventory
	now         time.Time
	read        *domainRead
	clusterID   string
	catalog     domain.CatalogView
	resources   map[string]domain.Target
	resOrder    []string
	evaluations []*evalModel
	evalByID    map[string]*evalModel
	frameworks  map[string]domain.FrameworkDefinition
	scanTimes   []*time.Time
	revision    string
	partial     bool
	empty       bool
}

func evalResourceID(rec domain.EvaluationRecord) string {
	if rec.ResourceID != "" {
		return rec.ResourceID
	}
	if rec.Target.ID != "" {
		return rec.Target.ID
	}
	return rec.Target.ResourceID()
}

func evalTargetDTO(rec domain.EvaluationRecord) dto.Target {
	t := rec.Target
	id := evalResourceID(rec)
	if id != "" {
		t.ID = id
	}
	return targetDTO(t)
}

func (e *Engine) loadComplianceBase(scope *policy.Scope, p *Params) (_ *complianceBase, retErr *Error) {
	_, span := telemetry.StartSpan(p.context(), "kubescape.query.prepare",
		attribute.String("kubescape.domain", "compliance"),
		attribute.Int("kubescape.query.requested_namespaces", len(p.Namespaces)),
	)
	defer func() {
		code := ""
		if retErr != nil {
			code = retErr.Code
		}
		telemetry.EndSpan(span, code)
	}()
	inv := p.inventory()
	if err := checkScopeInventory(scope, inv); err != nil {
		return nil, err
	}
	snap, read, err := e.complianceRead()
	if err != nil {
		return nil, err
	}
	return e.buildComplianceBase(scope, inv, snap, read, e.now()), nil
}

func (e *Engine) loadComplianceBaseChecked(scope *policy.Scope, p *Params) (*complianceBase, *Error) {
	b, err := e.loadComplianceBase(scope, p)
	if err != nil {
		return nil, err
	}
	if rerr := revisionErrorIfChanged(b.revision, p.Revision); rerr != nil {
		return nil, rerr
	}
	return b, nil
}

func (e *Engine) buildComplianceBase(scope *policy.Scope, inv Inventory, snap *store.ComplianceSnapshot, read *domainRead, now time.Time) *complianceBase {
	data := snap.Data
	b := &complianceBase{
		snap: snap, scope: scope, inv: inv, now: now, read: read,
		clusterID: data.ClusterID, catalog: data.Catalog,
		resources:  map[string]domain.Target{},
		evalByID:   map[string]*evalModel{},
		frameworks: map[string]domain.FrameworkDefinition{},
	}
	if b.clusterID == "" && scope != nil {
		b.clusterID = scope.ClusterID
	}
	for _, f := range data.Catalog.Frameworks {
		b.frameworks[f.ID] = f
	}
	for _, t := range data.Resources {
		if !scope.TargetAllowed(t.Namespace, t.ClusterScoped) {
			continue
		}
		if t.ClusterScoped && len(inv.Namespaces) > 0 {
			continue
		}
		if !t.ClusterScoped && !inv.hasNamespace(t.Namespace) {
			continue
		}
		if !inv.hasKind(t.Kind) {
			continue
		}
		if t.ID == "" {
			t.ID = t.ResourceID()
		}
		b.resources[t.ID] = t
		b.resOrder = append(b.resOrder, t.ID)
	}
	sort.Strings(b.resOrder)
	for i := range data.Evaluations {
		rec := data.Evaluations[i]
		t := rec.Target
		if !scope.TargetAllowed(t.Namespace, t.ClusterScoped) {
			continue
		}
		if t.ClusterScoped && len(inv.Namespaces) > 0 {
			continue
		}
		if !t.ClusterScoped && !inv.hasNamespace(t.Namespace) {
			continue
		}
		if !inv.hasKind(t.Kind) {
			continue
		}
		resID := evalResourceID(rec)
		if _, ok := b.resources[resID]; !ok {
			t.ID = resID
			b.resources[resID] = t
			b.resOrder = append(b.resOrder, resID)
		}
		em := &evalModel{rec: rec, target: evalTargetDTO(rec), resID: resID}
		b.evaluations = append(b.evaluations, em)
		b.evalByID[rec.ID] = em
	}
	sort.Strings(b.resOrder)
	sort.SliceStable(b.evaluations, func(i, j int) bool { return b.evaluations[i].rec.ID < b.evaluations[j].rec.ID })

	// Scan-time summary per visible resource (latest known evaluation time).
	byRes := map[string][]*evalModel{}
	for _, em := range b.evaluations {
		byRes[em.resID] = append(byRes[em.resID], em)
	}
	for _, rid := range b.resOrder {
		var latest *time.Time
		for _, em := range byRes[rid] {
			if em.rec.ScanTime != nil {
				latest = updateMaxTime(latest, em.rec.ScanTime)
			}
		}
		b.scanTimes = append(b.scanTimes, latest)
	}
	if len(b.resources) == 0 && len(b.evaluations) == 0 {
		b.empty = true
	}
	if hasScopedGap(snap.Gaps, scope, inv) {
		b.partial = true
	}
	for _, em := range b.evaluations {
		if em.rec.Status == domain.EvaluationFailed {
			switch em.rec.EvidenceState {
			case domain.EvidencePending, domain.EvidenceUnavailable, domain.EvidenceWithheld:
				b.partial = true
			}
		}
	}
	b.revision = b.computeRevision()
	return b
}

func (b *complianceBase) computeRevision() string {
	h := sha256.New()
	add := func(parts ...string) {
		for _, p := range parts {
			_, _ = h.Write([]byte(p))
			_, _ = h.Write([]byte{0})
		}
	}
	addJSON := func(v any) {
		raw, _ := json.Marshal(v)
		_, _ = h.Write(raw)
		_, _ = h.Write([]byte{0})
	}
	add(schemaRulesVersion, "compliance", b.clusterID, strings.Join(scopeParts(b.scope), ","))
	add(strings.Join(b.inv.Namespaces, ","), strings.Join(b.inv.Kinds, ","))
	add(b.catalog.Revision)
	for _, rid := range b.resOrder {
		t := b.resources[rid]
		addJSON(t)
	}
	for _, em := range b.evaluations {
		addJSON(em.rec)
	}
	addJSON(b.catalog.Revision)
	return "rev_" + hex.EncodeToString(h.Sum(nil)[:24])
}

func (b *complianceBase) state() string {
	if b.read != nil && b.read.stale {
		return dto.StateStale
	}
	if b.partial {
		return dto.StatePartial
	}
	if b.empty {
		return dto.StateEmpty
	}
	return dto.StateReady
}

func (b *complianceBase) warnings() []dto.Warning {
	list := baseSourceWarnings(b.snap.Warnings, b.inv)
	pending, withheld, unavailable := 0, 0, 0
	for _, em := range b.evaluations {
		if em.rec.Status != domain.EvaluationFailed {
			continue
		}
		switch em.rec.EvidenceState {
		case domain.EvidencePending:
			pending++
		case domain.EvidenceWithheld:
			withheld++
		case domain.EvidenceUnavailable:
			unavailable++
		}
	}
	if pending > 0 {
		list = appendWarning(list, "evidence_pending", "Some configuration evidence is pending.", countPtr(pending))
	}
	if withheld > 0 {
		list = appendWarning(list, "evidence_withheld", "Some configuration evidence was withheld for safety.", countPtr(withheld))
	}
	if unavailable > 0 {
		list = appendWarning(list, "evidence_unavailable", "Some configuration evidence is unavailable.", countPtr(unavailable))
	}
	if b.partial {
		list = appendWarning(list, "partial_data", "Some visible compliance evidence is incomplete.", nil)
	}
	return capWarnings(list)
}

func (e *Engine) complianceMeta(b *complianceBase) dto.Meta {
	last, oldest, unknown, age := scanAgeTimes(b.scanTimes, e.oldScanThreshold(), b.now)
	catRev := b.catalog.Revision
	return buildMeta(dto.DomainCompliance, b.scope, b.revision, &catRev, b.state(), b.read != nil && b.read.refreshing, last, oldest, unknown, age, b.read, b.warnings(), b.now)
}

func (b *complianceBase) framework(id string) (domain.FrameworkDefinition, *Error) {
	if id == "" {
		return domain.FrameworkDefinition{}, nil
	}
	f, ok := b.frameworks[id]
	if !ok {
		return domain.FrameworkDefinition{}, ErrInvalidFilter("Unknown framework.")
	}
	return f, nil
}

func controlSet(controls []string) map[string]bool {
	m := make(map[string]bool, len(controls))
	for _, c := range controls {
		m[c] = true
	}
	return m
}

func (b *complianceBase) selectedEvaluations(frameworkID string) []*evalModel {
	if frameworkID == "" {
		return b.evaluations
	}
	f, ok := b.frameworks[frameworkID]
	if !ok {
		return nil
	}
	set := controlSet(f.Controls)
	out := make([]*evalModel, 0)
	for _, em := range b.evaluations {
		if set[em.rec.ControlID] {
			out = append(out, em)
		}
	}
	return out
}

func observedControlIDs(evals []*evalModel) []string {
	seen := map[string]bool{}
	for _, em := range evals {
		if em.rec.ControlID != "" {
			seen[em.rec.ControlID] = true
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func sortedControls(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func failedResourcesCount(evals []*evalModel, selected map[string]bool) int {
	res := map[string]bool{}
	for _, em := range evals {
		if selected[em.rec.ControlID] && em.rec.Status == domain.EvaluationFailed {
			res[em.resID] = true
		}
	}
	return len(res)
}

func buildScoreDTO(evals []*evalModel, selected []string, catalogControls *int, source string) dto.Score {
	set := controlSet(selected)
	counts := map[string]domain.EvalCounts{}
	for _, em := range evals {
		if !set[em.rec.ControlID] {
			continue
		}
		c := counts[em.rec.ControlID]
		c.Add(em.rec.Status)
		counts[em.rec.ControlID] = c
	}
	fr := failedResourcesCount(evals, set)
	res := domain.ComputeScore(selected, counts, catalogControls, source, fr)
	return dto.Score{
		ScoreSource: res.ScoreSource, ObservedScore: res.ObservedScore, UpstreamComplianceScore: nil,
		FullyPassedPercent: res.FullyPassedPercent, CatalogControls: res.CatalogControls,
		ObservedControls: res.ObservedControls, EvaluatedControls: res.EvaluatedControls,
		FullyPassedControls: res.FullyPassedControls, FailedControls: res.FailedControls,
		SkippedOnlyControls: res.SkippedOnlyControls, NoDataControls: res.NoDataControls,
		UnscoredControls: res.UnscoredControls, FailedEvaluations: res.FailedEvaluations,
		FailedResources: res.FailedResources, ControlCoveragePercent: res.ControlCoveragePercent,
	}
}

func (b *complianceBase) selectedPopulation(frameworkID string, selectedEvals []*evalModel) []string {
	if frameworkID != "" {
		if f, ok := b.frameworks[frameworkID]; ok {
			return sortedControls(f.Controls)
		}
		return nil
	}
	return observedControlIDs(selectedEvals)
}

func (e *Engine) ComplianceSummary(scope *policy.Scope, p *Params) (*dto.ComplianceSummaryResponse, *Error) {
	b, err := e.loadComplianceBaseChecked(scope, p)
	if err != nil {
		return nil, err
	}
	if _, ferr := b.framework(p.Framework); ferr != nil {
		return nil, ferr
	}
	selectedEvals := b.selectedEvaluations(p.Framework)
	population := b.selectedPopulation(p.Framework, selectedEvals)
	var catalogControls *int
	source := "observed-controls"
	if p.Framework != "" {
		if f, ok := b.frameworks[p.Framework]; ok {
			n := len(f.Controls)
			catalogControls = &n
			source = "catalog-reconstructed"
		}
	}
	score := buildScoreDTO(selectedEvals, population, catalogControls, source)
	var failedBySeverity dto.SeverityCounts
	evidence := dto.EvidenceCounts{}
	for _, em := range selectedEvals {
		if em.rec.Status != domain.EvaluationFailed {
			continue
		}
		sev := em.rec.Severity
		if sev == "" {
			sev = domain.SeverityUnknown
		}
		switch sev {
		case domain.SeverityCritical:
			failedBySeverity.Critical++
		case domain.SeverityHigh:
			failedBySeverity.High++
		case domain.SeverityMedium:
			failedBySeverity.Medium++
		case domain.SeverityLow:
			failedBySeverity.Low++
		case domain.SeverityNegligible:
			failedBySeverity.Negligible++
		default:
			failedBySeverity.Unknown++
		}
		switch em.rec.EvidenceState {
		case domain.EvidenceReady:
			evidence.Ready++
		case domain.EvidencePending:
			evidence.Pending++
		case domain.EvidenceWithheld:
			evidence.Withheld++
		case domain.EvidenceUnavailable:
			evidence.Unavailable++
		case domain.EvidenceDisabled:
			evidence.Disabled++
		default:
			evidence.Unavailable++
		}
	}
	resourcesWithEval := map[string]bool{}
	for _, em := range selectedEvals {
		if em.rec.Status == domain.EvaluationPassed || em.rec.Status == domain.EvaluationFailed {
			resourcesWithEval[em.resID] = true
		}
	}
	unmapped := map[string]bool{}
	for _, em := range b.evaluations {
		if _, ok := b.catalog.Controls[em.rec.ControlID]; !ok {
			unmapped[em.rec.ControlID] = true
		}
	}
	var selectedFramework *string
	if p.Framework != "" {
		v := p.Framework
		selectedFramework = &v
	}
	data := dto.ComplianceSummary{
		ClusterName: e.clusterName(), SelectedFramework: selectedFramework,
		Score: &score, FailedBySeverity: &failedBySeverity,
		ObservedResources: len(b.resources), ResourcesWithEvaluations: len(resourcesWithEval),
		UnmappedControlCount: len(unmapped), Evidence: evidence,
	}
	return &dto.ComplianceSummaryResponse{Meta: e.complianceMeta(b), Data: data}, nil
}

func (e *Engine) ComplianceFrameworks(scope *policy.Scope, p *Params) (*dto.FrameworkPage, *Error) {
	allowed := map[string]bool{"name": true, "observedScore": true, "evaluatedControls": true, "failedControls": true}
	sortKey, err := resolveSort(p.Sort, "name", allowed)
	if err != nil {
		return nil, err
	}
	order := p.Order
	if order == "" {
		order = "asc"
	}
	desc := order == "desc"
	b, err := e.loadComplianceBaseChecked(scope, p)
	if err != nil {
		return nil, err
	}
	rows := make([]dto.Framework, 0, len(b.catalog.Frameworks))
	for _, f := range b.catalog.Frameworks {
		evals := b.selectedEvaluations(f.ID)
		n := len(f.Controls)
		score := buildScoreDTO(evals, sortedControls(f.Controls), &n, "catalog-reconstructed")
		rows = append(rows, dto.Framework{
			ID: f.ID, Name: f.Name, Score: score, CatalogRevision: b.catalog.Revision,
		})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch sortKey {
		case "name":
			c := compareStrings(caseFold(a.Name), caseFold(b.Name))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		case "observedScore":
			if c := compareFloat(a.Score.ObservedScore, b.Score.ObservedScore, desc); c != 0 {
				return c < 0
			}
		case "evaluatedControls":
			if a.Score.EvaluatedControls != b.Score.EvaluatedControls {
				if desc {
					return a.Score.EvaluatedControls > b.Score.EvaluatedControls
				}
				return a.Score.EvaluatedControls < b.Score.EvaluatedControls
			}
		case "failedControls":
			if a.Score.FailedControls != b.Score.FailedControls {
				if desc {
					return a.Score.FailedControls > b.Score.FailedControls
				}
				return a.Score.FailedControls < b.Score.FailedControls
			}
		}
		return a.ID < b.ID
	})
	items, total := pageBounds(rows, p.Limit, p.Offset)
	return &dto.FrameworkPage{Meta: e.complianceMeta(b), Total: total, Limit: p.Limit, Offset: p.Offset, Items: items}, nil
}

func resultStatusOrder(status string) int {
	switch status {
	case dto.ResultFailed:
		return 0
	case dto.ResultIndeterminate:
		return 1
	case dto.ResultPassed:
		return 2
	case dto.ResultExcepted:
		return 3
	case dto.ResultSkipped:
		return 4
	case dto.ResultNoData:
		return 5
	default:
		return 6
	}
}

func evalStatusOrder(status string) int {
	switch status {
	case dto.EvaluationFailed:
		return 0
	case dto.EvaluationOther:
		return 1
	case dto.EvaluationPassed:
		return 2
	case dto.EvaluationSkipped:
		return 3
	case dto.EvaluationExcepted:
		return 4
	default:
		return 5
	}
}

func validateResultStatus(raw string) *Error {
	if raw == "" {
		return nil
	}
	switch raw {
	case dto.ResultPassed, dto.ResultFailed, dto.ResultSkipped, dto.ResultExcepted, dto.ResultIndeterminate, dto.ResultNoData:
		return nil
	default:
		return ErrInvalidFilter("Unsupported result status.")
	}
}

func validateEvalStatus(raw string) *Error {
	if raw == "" {
		return nil
	}
	switch raw {
	case dto.EvaluationPassed, dto.EvaluationFailed, dto.EvaluationSkipped, dto.EvaluationExcepted, dto.EvaluationOther:
		return nil
	default:
		return ErrInvalidFilter("Unsupported evaluation status.")
	}
}

func sanitizePtr(s string, max int) *string {
	t, _ := domain.SanitizeText(s, max)
	if t == "" {
		return nil
	}
	return &t
}

func (b *complianceBase) controlName(frameworkID, controlID string) (string, string) {
	if frameworkID != "" {
		if f, ok := b.frameworks[frameworkID]; ok {
			if n := strings.TrimSpace(f.ControlNames[controlID]); n != "" {
				n, _ = domain.SanitizeText(n, 512)
				if n != "" {
					return n, "catalog"
				}
			}
		}
	}
	if ctl, ok := b.catalog.Controls[controlID]; ok {
		if n := strings.TrimSpace(ctl.Name); n != "" {
			n, _ = domain.SanitizeText(n, 512)
			if n != "" {
				return n, "catalog"
			}
		}
	}
	if controlID == "" {
		return "unknown", "identifier"
	}
	return controlID, "identifier"
}

func (b *complianceBase) frameworkIDsFor(controlID string) []string {
	if ctl, ok := b.catalog.Controls[controlID]; ok && len(ctl.FrameworkIDs) > 0 {
		out := append([]string(nil), ctl.FrameworkIDs...)
		if len(out) > 64 {
			out = out[:64]
		}
		sort.Strings(out)
		return out
	}
	var ids []string
	for _, f := range b.catalog.Frameworks {
		for _, cid := range f.Controls {
			if cid == controlID {
				ids = append(ids, f.ID)
				break
			}
		}
	}
	sort.Strings(ids)
	if len(ids) > 64 {
		ids = ids[:64]
	}
	if ids == nil {
		return []string{}
	}
	return ids
}

func (b *complianceBase) remediationSummary(controlID string) *string {
	ctl, ok := b.catalog.Controls[controlID]
	if !ok {
		return nil
	}
	return sanitizePtr(ctl.Remediation, 512)
}

func highestSeverityForControl(evals []*evalModel, controlID string) domain.Severity {
	var sevs []domain.Severity
	for _, em := range evals {
		if em.rec.ControlID != controlID {
			continue
		}
		s := em.rec.Severity
		if s == "" {
			s = domain.SeverityUnknown
		}
		sevs = append(sevs, s)
	}
	if len(sevs) == 0 {
		return domain.SeverityUnknown
	}
	sev, _ := domain.HighestSeverity(sevs)
	return sev
}

func (b *complianceBase) buildControlRows(frameworkID string, evals []*evalModel) []dto.Control {
	selectedEvals := evals
	if frameworkID != "" {
		selectedEvals = b.selectedEvaluations(frameworkID)
	}
	population := b.selectedPopulation(frameworkID, selectedEvals)
	rows := make([]dto.Control, 0, len(population))
	for _, cid := range population {
		counts := domain.EvalCounts{}
		for _, em := range selectedEvals {
			if em.rec.ControlID == cid {
				counts.Add(em.rec.Status)
			}
		}
		sev := highestSeverityForControl(selectedEvals, cid)
		name, _ := b.controlName(frameworkID, cid)
		rows = append(rows, dto.Control{
			ID: cid, Name: name, Severity: string(sev), Status: string(counts.Result()),
			ObservedScore: counts.ObservedScore(),
			Resources: dto.EvaluationCounts{
				Passed: counts.Passed, Failed: counts.Failed, Skipped: counts.Skipped,
				Excepted: counts.Excepted, Other: counts.Other, Total: counts.Total,
			},
			FrameworkIDs: b.frameworkIDsFor(cid), RemediationSummary: b.remediationSummary(cid),
		})
	}
	return rows
}

func severityFilterSet(p *Params) map[domain.Severity]bool {
	if len(p.Severity) == 0 {
		return nil
	}
	m := map[domain.Severity]bool{}
	for _, s := range p.Severity {
		m[s] = true
	}
	return m
}

func (e *Engine) ComplianceControls(scope *policy.Scope, p *Params) (*dto.ControlPage, *Error) {
	allowed := map[string]bool{"status": true, "severity": true, "id": true, "name": true, "observedScore": true}
	sortKey, err := resolveSort(p.Sort, "status", allowed)
	if err != nil {
		return nil, err
	}
	if verr := validateResultStatus(p.Status); verr != nil {
		return nil, verr
	}
	order := p.Order
	if order == "" {
		order = "asc"
	}
	desc := order == "desc"
	b, err := e.loadComplianceBaseChecked(scope, p)
	if err != nil {
		return nil, err
	}
	if _, ferr := b.framework(p.Framework); ferr != nil {
		return nil, ferr
	}
	allRows := b.buildControlRows(p.Framework, b.evaluations)
	rows := make([]dto.Control, 0, len(allRows))
	sevSet := severityFilterSet(p)
	search := caseFold(p.Search)
	for _, r := range allRows {
		if sevSet != nil && !sevSet[domain.Severity(r.Severity)] {
			continue
		}
		if p.Status != "" && r.Status != p.Status {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(r.ID+"\x00"+r.Name), search) {
			continue
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch sortKey {
		case "status":
			ra, rb := resultStatusOrder(a.Status), resultStatusOrder(b.Status)
			if ra != rb {
				if desc {
					return ra > rb
				}
				return ra < rb
			}
		case "severity":
			if c := compareRank(domain.Severity(a.Severity), domain.Severity(b.Severity), desc); c != 0 {
				return c < 0
			}
		case "id":
			c := compareStrings(caseFold(a.ID), caseFold(b.ID))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		case "name":
			c := compareStrings(caseFold(a.Name), caseFold(b.Name))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		case "observedScore":
			if c := compareFloat(a.ObservedScore, b.ObservedScore, desc); c != 0 {
				return c < 0
			}
		}
		return a.ID < b.ID
	})
	items, total := pageBounds(rows, p.Limit, p.Offset)
	return &dto.ControlPage{Meta: e.complianceMeta(b), Total: total, Limit: p.Limit, Offset: p.Offset, Items: items}, nil
}

func (e *Engine) ComplianceControlDetail(scope *policy.Scope, p *Params, id string) (*dto.ControlDetailResponse, *Error) {
	b, err := e.loadComplianceBase(scope, p)
	if err != nil {
		return nil, err
	}
	if _, ferr := b.framework(p.Framework); ferr != nil {
		return nil, ferr
	}
	population := b.selectedPopulation(p.Framework, b.evaluations)
	foundBase := false
	for _, cid := range population {
		if cid == id {
			foundBase = true
			break
		}
	}
	if !foundBase {
		return nil, ErrNotFound()
	}
	if rerr := revisionErrorIfChanged(b.revision, p.Revision); rerr != nil {
		return nil, rerr
	}
	rows := b.buildControlRows(p.Framework, b.evaluations)
	var row *dto.Control
	for i := range rows {
		if rows[i].ID == id {
			r := rows[i]
			row = &r
			break
		}
	}
	if row == nil {
		return nil, ErrNotFound()
	}
	_, nameSource := b.controlName(p.Framework, id)
	var desc *string
	var refs []string
	if ctl, ok := b.catalog.Controls[id]; ok {
		desc = sanitizePtr(ctl.Description, 4096)
		clean, _ := domain.SanitizeURLs(ctl.References, 12)
		refs = clean
	}
	if refs == nil {
		refs = []string{}
	}
	detail := dto.ControlDetail{
		Control: *row, NameSource: nameSource, Description: desc, References: refs,
	}
	return &dto.ControlDetailResponse{Meta: e.complianceMeta(b), Data: detail}, nil
}

type resourceRowBuild struct {
	row      dto.Resource
	target   domain.Target
	evals    []*evalModel
	severity domain.Severity
	search   string
}

func resourceEvidenceState(evals []*evalModel) domain.EvidenceState {
	if len(evals) == 0 {
		return domain.EvidenceReady
	}
	hasFailed := false
	allDisabled := true
	for _, em := range evals {
		if em.rec.EvidenceState != domain.EvidenceDisabled {
			allDisabled = false
		}
		if em.rec.Status == domain.EvaluationFailed {
			hasFailed = true
		}
	}
	if allDisabled {
		return domain.EvidenceDisabled
	}
	if !hasFailed {
		return domain.EvidenceReady
	}
	hasPending, hasWithheld, hasUnavailable := false, false, false
	for _, em := range evals {
		if em.rec.Status != domain.EvaluationFailed {
			continue
		}
		switch em.rec.EvidenceState {
		case domain.EvidencePending:
			hasPending = true
		case domain.EvidenceWithheld:
			hasWithheld = true
		case domain.EvidenceUnavailable:
			hasUnavailable = true
		}
	}
	switch {
	case hasUnavailable:
		return domain.EvidenceUnavailable
	case hasWithheld:
		return domain.EvidenceWithheld
	case hasPending:
		return domain.EvidencePending
	default:
		return domain.EvidenceReady
	}
}

func (b *complianceBase) buildResourceRows(frameworkID string) []resourceRowBuild {
	selected := b.selectedEvaluations(frameworkID)
	byRes := map[string][]*evalModel{}
	for _, em := range selected {
		byRes[em.resID] = append(byRes[em.resID], em)
	}
	rows := make([]resourceRowBuild, 0, len(b.resOrder))
	for _, rid := range b.resOrder {
		t := b.resources[rid]
		if t.ID == "" {
			t.ID = rid
		}
		evals := byRes[rid]
		counts := domain.EvalCounts{}
		var failedSev dto.SeverityCounts
		var sevs []domain.Severity
		var last *time.Time
		for _, em := range evals {
			counts.Add(em.rec.Status)
			sev := em.rec.Severity
			if sev == "" {
				sev = domain.SeverityUnknown
			}
			sevs = append(sevs, sev)
			if em.rec.ScanTime != nil {
				last = updateMaxTime(last, em.rec.ScanTime)
			}
			if em.rec.Status == domain.EvaluationFailed {
				switch sev {
				case domain.SeverityCritical:
					failedSev.Critical++
				case domain.SeverityHigh:
					failedSev.High++
				case domain.SeverityMedium:
					failedSev.Medium++
				case domain.SeverityLow:
					failedSev.Low++
				case domain.SeverityNegligible:
					failedSev.Negligible++
				default:
					failedSev.Unknown++
				}
			}
		}
		highestSev := domain.SeverityUnknown
		if len(sevs) > 0 {
			highestSev, _ = domain.HighestSeverity(sevs)
		}
		tdto := targetDTO(t)
		row := dto.Resource{
			ID: rid, Target: tdto, Status: string(counts.Result()),
			Controls: dto.EvaluationCounts{
				Passed: counts.Passed, Failed: counts.Failed, Skipped: counts.Skipped,
				Excepted: counts.Excepted, Other: counts.Other, Total: counts.Total,
			},
			FailedBySeverity: failedSev, ObservedPassPercent: counts.ObservedScore(),
			LastScanAt: formatTime(last), EvidenceState: string(resourceEvidenceState(evals)),
		}
		var parts []string
		parts = append(parts, rid, tdto.Kind, tdto.Name, stringPtr(tdto.Namespace), stringPtr(tdto.APIGroup), stringPtr(tdto.APIVersion))
		for _, em := range evals {
			parts = append(parts, em.rec.ControlID)
			name, _ := b.controlName(frameworkID, em.rec.ControlID)
			parts = append(parts, name)
		}
		search := strings.ToLower(strings.Join(parts, "\x00"))
		rows = append(rows, resourceRowBuild{row: row, target: t, evals: evals, severity: highestSev, search: search})
	}
	return rows
}

func (e *Engine) ComplianceResources(scope *policy.Scope, p *Params) (*dto.ResourcePage, *Error) {
	allowed := map[string]bool{"status": true, "severity": true, "name": true, "failedControls": true, "lastScanAt": true}
	sortKey, err := resolveSort(p.Sort, "status", allowed)
	if err != nil {
		return nil, err
	}
	if verr := validateResultStatus(p.Status); verr != nil {
		return nil, verr
	}
	order := p.Order
	if order == "" {
		order = "asc"
	}
	desc := order == "desc"
	b, err := e.loadComplianceBaseChecked(scope, p)
	if err != nil {
		return nil, err
	}
	if _, ferr := b.framework(p.Framework); ferr != nil {
		return nil, ferr
	}
	allRows := b.buildResourceRows(p.Framework)
	rows := make([]resourceRowBuild, 0, len(allRows))
	sevSet := severityFilterSet(p)
	search := caseFold(p.Search)
	for _, r := range allRows {
		if p.Status != "" && r.row.Status != p.Status {
			continue
		}
		if sevSet != nil {
			match := false
			for _, em := range r.evals {
				sev := em.rec.Severity
				if sev == "" {
					sev = domain.SeverityUnknown
				}
				if sevSet[sev] {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		if search != "" && !strings.Contains(r.search, search) {
			continue
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch sortKey {
		case "status":
			ra, rb := resultStatusOrder(a.row.Status), resultStatusOrder(b.row.Status)
			if ra != rb {
				if desc {
					return ra > rb
				}
				return ra < rb
			}
		case "severity":
			if c := compareRank(a.severity, b.severity, desc); c != 0 {
				return c < 0
			}
		case "name":
			c := compareStrings(caseFold(a.row.Target.Name), caseFold(b.row.Target.Name))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		case "failedControls":
			if a.row.Controls.Failed != b.row.Controls.Failed {
				if desc {
					return a.row.Controls.Failed > b.row.Controls.Failed
				}
				return a.row.Controls.Failed < b.row.Controls.Failed
			}
		case "lastScanAt":
			at, _ := parseTimePtr(a.row.LastScanAt)
			bt, _ := parseTimePtr(b.row.LastScanAt)
			if c := compareTimeOpt(at, bt, desc); c != 0 {
				return c < 0
			}
		}
		return a.row.ID < b.row.ID
	})
	itemsAll := make([]dto.Resource, 0, len(rows))
	for _, r := range rows {
		itemsAll = append(itemsAll, r.row)
	}
	items, total := pageBounds(itemsAll, p.Limit, p.Offset)
	return &dto.ResourcePage{Meta: e.complianceMeta(b), Total: total, Limit: p.Limit, Offset: p.Offset, Items: items}, nil
}

func (e *Engine) ComplianceResourceDetail(scope *policy.Scope, p *Params, id string) (*dto.ResourceDetailResponse, *Error) {
	b, err := e.loadComplianceBase(scope, p)
	if err != nil {
		return nil, err
	}
	if _, ferr := b.framework(p.Framework); ferr != nil {
		return nil, ferr
	}
	if _, ok := b.resources[id]; !ok {
		return nil, ErrNotFound()
	}
	if rerr := revisionErrorIfChanged(b.revision, p.Revision); rerr != nil {
		return nil, rerr
	}
	rows := b.buildResourceRows(p.Framework)
	for _, r := range rows {
		if r.row.ID == id {
			detail := dto.ResourceDetail{
				Resource: r.row, RelatedTargets: []dto.Target{}, PreviewTruncated: false,
			}
			return &dto.ResourceDetailResponse{Meta: e.complianceMeta(b), Data: detail}, nil
		}
	}
	return nil, ErrNotFound()
}

func (e *Engine) ComplianceEvaluations(scope *policy.Scope, p *Params) (*dto.EvaluationPage, *Error) {
	allowed := map[string]bool{"severity": true, "status": true, "controlId": true, "resource": true, "lastScanAt": true}
	sortKey, err := resolveSort(p.Sort, "severity", allowed)
	if err != nil {
		return nil, err
	}
	if verr := validateEvalStatus(p.Status); verr != nil {
		return nil, verr
	}
	order := p.Order
	if order == "" {
		order = "desc"
	}
	desc := order == "desc"
	b, err := e.loadComplianceBaseChecked(scope, p)
	if err != nil {
		return nil, err
	}
	if _, ferr := b.framework(p.Framework); ferr != nil {
		return nil, ferr
	}
	selected := b.selectedEvaluations(p.Framework)
	rows := make([]dto.Evaluation, 0, len(selected))
	sevSet := severityFilterSet(p)
	search := caseFold(p.Search)
	for _, em := range selected {
		rec := em.rec
		sev := rec.Severity
		if sev == "" {
			sev = domain.SeverityUnknown
		}
		if p.ControlID != "" && rec.ControlID != p.ControlID {
			continue
		}
		if p.ResourceID != "" && em.resID != p.ResourceID {
			continue
		}
		if p.Status != "" && string(rec.Status) != p.Status {
			continue
		}
		if sevSet != nil && !sevSet[sev] {
			continue
		}
		if search != "" {
			name, _ := b.controlName(p.Framework, rec.ControlID)
			hay := strings.ToLower(strings.Join([]string{
				rec.ID, rec.ControlID, name, em.resID, em.target.Kind, em.target.Name,
				stringPtr(em.target.Namespace), stringPtr(em.target.APIGroup), stringPtr(em.target.APIVersion),
			}, "\x00"))
			if !strings.Contains(hay, search) {
				continue
			}
		}
		state := rec.EvidenceState
		if state == "" {
			state = domain.EvidenceReady
		}
		rows = append(rows, dto.Evaluation{
			ID: rec.ID, ControlID: rec.ControlID, Resource: em.target,
			Status: string(rec.Status), Severity: string(sev),
			SubStatus: sanitizePtr(rec.SubStatus, 512), EvidenceState: string(state),
			LastScanAt: formatTime(rec.ScanTime),
		})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch sortKey {
		case "severity":
			if c := compareRank(domain.Severity(a.Severity), domain.Severity(b.Severity), desc); c != 0 {
				return c < 0
			}
		case "status":
			ra, rb := evalStatusOrder(a.Status), evalStatusOrder(b.Status)
			if ra != rb {
				if desc {
					return ra > rb
				}
				return ra < rb
			}
		case "controlId":
			c := compareStrings(caseFold(a.ControlID), caseFold(b.ControlID))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		case "resource":
			c := compareStrings(caseFold(targetDisplay(a.Resource)), caseFold(targetDisplay(b.Resource)))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		case "lastScanAt":
			at, _ := parseTimePtr(a.LastScanAt)
			bt, _ := parseTimePtr(b.LastScanAt)
			if c := compareTimeOpt(at, bt, desc); c != 0 {
				return c < 0
			}
		}
		return a.ID < b.ID
	})
	// The OpenAPI sort key for resource is named "resource"; accept it as an
	// alias without exposing arbitrary values.
	_ = sortKey
	items, total := pageBounds(rows, p.Limit, p.Offset)
	return &dto.EvaluationPage{Meta: e.complianceMeta(b), Total: total, Limit: p.Limit, Offset: p.Offset, Items: items}, nil
}

func (b *complianceBase) controlIDInFramework(frameworkID, controlID string) bool {
	if frameworkID == "" {
		return true
	}
	f, ok := b.frameworks[frameworkID]
	if !ok {
		return false
	}
	for _, c := range f.Controls {
		if c == controlID {
			return true
		}
	}
	return false
}

func (e *Engine) ComplianceEvidence(scope *policy.Scope, p *Params, evalID string) (*dto.EvidencePage, *Error) {
	allowed := map[string]bool{"ruleName": true, "id": true}
	sortKey, err := resolveSort(p.Sort, "ruleName", allowed)
	if err != nil {
		return nil, err
	}
	order := p.Order
	if order == "" {
		order = "asc"
	}
	desc := order == "desc"
	b, err := e.loadComplianceBase(scope, p)
	if err != nil {
		return nil, err
	}
	if _, ferr := b.framework(p.Framework); ferr != nil {
		return nil, ferr
	}
	em := b.evalByID[evalID]
	if em == nil {
		return nil, ErrNotFound()
	}
	if !b.controlIDInFramework(p.Framework, em.rec.ControlID) {
		return nil, ErrNotFound()
	}
	if rerr := revisionErrorIfChanged(b.revision, p.Revision); rerr != nil {
		return nil, rerr
	}
	rows := make([]dto.Evidence, 0, len(em.rec.Evidence))
	for _, item := range em.rec.Evidence {
		rows = append(rows, dto.Evidence{
			ID: item.ID, EvaluationID: em.rec.ID,
			RuleName: copyStrPtr(item.RuleName), FailedPath: copyStrPtr(item.FailedPath),
			FixPath: copyStrPtr(item.FixPath), Guidance: copyStrPtr(item.Guidance),
			Source: item.Source, Withheld: item.Withheld,
		})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch sortKey {
		case "ruleName":
			an, bn := a.RuleName != nil, b.RuleName != nil
			if !an && !bn {
				break
			}
			if !an {
				return false // null last both directions
			}
			if !bn {
				return true
			}
			c := compareStrings(caseFold(*a.RuleName), caseFold(*b.RuleName))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		case "id":
			c := compareStrings(caseFold(a.ID), caseFold(b.ID))
			if desc {
				c = -c
			}
			if c != 0 {
				return c < 0
			}
		}
		return a.ID < b.ID
	})
	items, total := pageBounds(rows, p.Limit, p.Offset)
	return &dto.EvidencePage{Meta: e.complianceMeta(b), Total: total, Limit: p.Limit, Offset: p.Offset, Items: items}, nil
}

func copyStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
