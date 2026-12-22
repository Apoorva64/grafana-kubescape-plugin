package query

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
)

type obsModel struct {
	obs       domain.Observation
	target    dto.Target
	imageText string
}

type findingModel struct {
	ID         string
	ImageID    string
	Candidate  domain.FindingCandidate
	Advisory   domain.AdvisoryIdentity
	Package    domain.PackageIdentity
	image      *imageModel
	reportKeys map[string]bool
	lastScan   *time.Time
	searchText string
	severity   domain.Severity
}

type imageModel struct {
	ID           string
	Digest       string
	DigestType   string
	Platform     string
	Tags         map[string]bool
	TagsList     []string
	Observations []*obsModel
	Workloads    map[string]bool
	Namespaces   map[string]bool
	Reports      map[string]bool
	Findings     []*findingModel
	LastScan     *time.Time
	ScanIDs      map[string]bool
	Measured     bool
	searchText   string
}

type exposureModel struct {
	ID            string
	Obs           *obsModel
	Finding       *findingModel
	ImageID       string
	WorkloadID    string
	Target        dto.Target
	ContainerID   string
	ContainerName string
	InUse         *bool
	LastScan      *time.Time
	searchText    string
}

type workloadBase struct {
	ID           string
	Target       dto.Target
	Observations []*obsModel
	Coverage     dto.Coverage
	Measured     bool
	Analyzed     int
	Images       map[string]bool
	ImageList    []string
	Reasons      []string
	LastScan     *time.Time
	Association  string
}

type vulnBase struct {
	snap          *store.VulnerabilitySnapshot
	scope         *policy.Scope
	inv           Inventory
	now           time.Time
	read          *domainRead
	clusterID     string
	observations  []*obsModel
	byObs         map[string]*obsModel
	images        map[string]*imageModel
	imageOrder    []string
	findings      map[string]*findingModel
	exposures     []*exposureModel
	workloads     map[string]*workloadBase
	workloadOrder []string
	reportKeys    map[string]bool
	revision      string
	scanTimes     []*time.Time
	partial       bool
	empty         bool
}

type vulnFilter struct {
	inv        Inventory
	severity   map[domain.Severity]bool
	fixable    string
	inUse      string
	search     string
	searchFold string
	imageID    string
	workloadID string
	advisoryID string
	packageID  string
}

func (f vulnFilter) narrow() bool {
	return len(f.severity) > 0 || f.fixable != "" || f.inUse != "" || f.advisoryID != "" || f.packageID != ""
}

func makeVulnFilter(p *Params, inv Inventory) vulnFilter {
	f := vulnFilter{
		inv: inv, fixable: p.Fixable, inUse: p.InUse, search: p.Search,
		searchFold: caseFold(p.Search), imageID: p.ImageID, workloadID: p.WorkloadID,
		advisoryID: p.AdvisoryID, packageID: p.PackageID,
	}
	if len(p.Severity) > 0 {
		f.severity = map[domain.Severity]bool{}
		for _, s := range p.Severity {
			f.severity[s] = true
		}
	}
	return f
}

func triMatches(tri string, v *bool) bool {
	switch tri {
	case "":
		return true
	case "true":
		return v != nil && *v
	case "false":
		return v != nil && !*v
	case "unknown":
		return v == nil
	default:
		return false
	}
}

func updateMaxTime(dst *time.Time, t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return dst
	}
	u := t.UTC()
	if dst == nil || u.After(*dst) {
		return &u
	}
	return dst
}

func boundedText(s string, max int) string {
	out, _ := domain.SanitizeText(s, max)
	return out
}

func boundedPtr(s string, max int) *string {
	v := boundedText(s, max)
	if v == "" {
		return nil
	}
	return &v
}

func targetDTO(t domain.Target) dto.Target {
	id := t.ID
	if id == "" {
		if t.ClusterScoped || t.Namespace == "" {
			id = t.ResourceID()
		} else {
			id = t.WorkloadID()
		}
	}
	var ns *string
	if !t.ClusterScoped && t.Namespace != "" {
		ns = boundedPtr(t.Namespace, 256)
	}
	return dto.Target{
		ID: id, Kind: boundedText(t.Kind, 256), Namespace: ns,
		Name: boundedText(t.Name, 512), APIGroup: boundedPtr(t.APIGroup, 512),
		APIVersion: boundedPtr(t.APIVersion, 512),
	}
}

func targetDisplay(t dto.Target) string {
	ns := ""
	if t.Namespace != nil {
		ns = *t.Namespace
	}
	if ns != "" {
		return t.Kind + " " + ns + "/" + t.Name
	}
	return t.Kind + " " + t.Name
}

func packageDTO(pkg domain.PackageIdentity) dto.Package {
	return dto.Package{
		ID: pkg.ID, Name: boundedText(pkg.Name, 512),
		InstalledVersion: boundedPtr(pkg.InstalledVersion, 512),
		PackageType:      boundedPtr(pkg.PackageType, 512),
		PURL:             boundedPtr(pkg.PURL, 2048),
	}
}

func cvssDTO(c *domain.Cvss) *dto.Cvss {
	if c == nil {
		return nil
	}
	out := &dto.Cvss{BaseScore: c.BaseScore}
	if c.Version != "" {
		v := c.Version
		out.Version = &v
	}
	if c.Vector != "" {
		v := c.Vector
		out.Vector = &v
	}
	if c.Source != "" {
		v := c.Source
		out.Source = &v
	}
	return out
}

func (e *Engine) buildVulnBase(scope *policy.Scope, inv Inventory, snap *store.VulnerabilitySnapshot, read *domainRead, now time.Time) *vulnBase {
	b := &vulnBase{
		snap: snap, scope: scope, inv: inv, now: now, read: read,
		clusterID:  snap.Data.ClusterID,
		byObs:      map[string]*obsModel{},
		images:     map[string]*imageModel{},
		findings:   map[string]*findingModel{},
		workloads:  map[string]*workloadBase{},
		reportKeys: map[string]bool{},
	}
	if b.clusterID == "" && scope != nil {
		b.clusterID = scope.ClusterID
	}
	for i := range snap.Data.Observations {
		obs := snap.Data.Observations[i]
		if obs.Unattributed || obs.Target.ID == "" {
			continue
		}
		if !scope.TargetAllowed(obs.Target.Namespace, obs.Target.ClusterScoped) {
			continue
		}
		if obs.Target.ClusterScoped && len(inv.Namespaces) > 0 {
			continue
		}
		if !obs.Target.ClusterScoped && !inv.hasNamespace(obs.Target.Namespace) {
			continue
		}
		if !inv.hasKind(obs.Target.Kind) {
			continue
		}
		om := &obsModel{obs: obs, target: targetDTO(obs.Target)}
		// Normalize target ID for workload grouping: vulnerability targets use
		// the workload opaque ID.
		if obs.Target.ID != "" {
			om.obs.Target.ID = obs.Target.ID
		}
		b.observations = append(b.observations, om)
		b.byObs[obs.ID] = om
		b.scanTimes = append(b.scanTimes, domain.TimePtrPtr(obs.ScanTime))
	}
	sort.SliceStable(b.observations, func(i, j int) bool { return b.observations[i].obs.ID < b.observations[j].obs.ID })

	// Group workloads and collect image metadata from verified observations.
	for _, om := range b.observations {
		obs := om.obs
		wid := obs.Target.ID
		wb := b.workloads[wid]
		if wb == nil {
			wb = &workloadBase{
				ID: wid, Target: om.target, Images: map[string]bool{},
				Reasons: []string{},
			}
			b.workloads[wid] = wb
			b.workloadOrder = append(b.workloadOrder, wid)
		}
		wb.Observations = append(wb.Observations, om)
		if obs.ScanTime != nil {
			wb.LastScan = updateMaxTime(wb.LastScan, obs.ScanTime)
		}
		if obs.Reason != "" && obs.Reason != "verified_report" {
			wb.Reasons = appendUnique(wb.Reasons, obs.Reason)
		}
		if obs.Outcome != domain.OutcomeAnalyzed {
			continue
		}
		wb.Analyzed++
		if obs.ImageID != "" {
			wb.Images[obs.ImageID] = true
			img := b.images[obs.ImageID]
			if img == nil {
				img = &imageModel{
					ID: obs.ImageID, Digest: obs.ImageDigest, DigestType: obs.DigestType,
					Platform: obs.Platform, Tags: map[string]bool{}, Workloads: map[string]bool{},
					Namespaces: map[string]bool{}, Reports: map[string]bool{}, ScanIDs: map[string]bool{},
					Measured: true,
				}
				if img.DigestType == "" {
					if i := strings.Index(img.Digest, ":"); i > 0 {
						img.DigestType = img.Digest[:i]
					}
				}
				b.images[obs.ImageID] = img
				b.imageOrder = append(b.imageOrder, obs.ImageID)
			}
			img.Observations = append(img.Observations, om)
			img.Workloads[wid] = true
			if obs.Target.Namespace != "" && !obs.Target.ClusterScoped {
				img.Namespaces[obs.Target.Namespace] = true
			}
			if tag := boundedText(obs.ImageReference, 512); tag != "" && tag == obs.ImageReference {
				img.Tags[tag] = true
			}
			img.LastScan = updateMaxTime(img.LastScan, obs.ScanTime)
			if obs.ScanID != "" {
				img.ScanIDs[obs.ScanID] = true
			}
			if obs.ReportKey != "" {
				if rep, ok := snap.Data.Reports[obs.ReportKey]; ok {
					img.Reports[obs.ReportKey] = true
					b.reportKeys[obs.ReportKey] = true
					if tag := boundedText(rep.Meta.ImageTag, 512); tag != "" && tag == rep.Meta.ImageTag {
						img.Tags[tag] = true
					}
					if rep.ScanTime != nil {
						img.LastScan = updateMaxTime(img.LastScan, rep.ScanTime)
					}
					if rep.ScanID != "" {
						img.ScanIDs[rep.ScanID] = true
					}
				} else {
					b.partial = true
				}
			}
			if obs.ReportPartial || obs.OmittedMatches > 0 {
				b.partial = true
			}
		}
	}
	sort.Strings(b.imageOrder)
	sort.Strings(b.workloadOrder)

	// Merge visible report candidates per visible image only.
	for _, imageID := range b.imageOrder {
		img := b.images[imageID]
		keys := make([]string, 0, len(img.Reports))
		for k := range img.Reports {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		cands := map[string][]domain.FindingCandidate{}
		reportKeysForFinding := map[string]map[string]bool{}
		for _, rk := range keys {
			rep, ok := snap.Data.Reports[rk]
			if !ok {
				continue
			}
			for _, c := range rep.Findings {
				cands[c.Key] = append(cands[c.Key], c)
				if reportKeysForFinding[c.Key] == nil {
					reportKeysForFinding[c.Key] = map[string]bool{}
				}
				reportKeysForFinding[c.Key][rk] = true
			}
		}
		ck := make([]string, 0, len(cands))
		for k := range cands {
			ck = append(ck, k)
		}
		sort.Strings(ck)
		for _, k := range ck {
			merged := domain.MergeCandidates(b.clusterID, cands[k])
			if merged.Key == "" {
				merged.Key = k
			}
			fid := domain.FindingIDFor(b.clusterID, imageID, merged.Advisory, merged.Package)
			fm := &findingModel{
				ID: fid, ImageID: imageID, Candidate: merged,
				Advisory: merged.Advisory, Package: merged.Package, image: img,
				reportKeys: reportKeysForFinding[k],
				severity:   merged.Severity,
			}
			// Finding scan time is the latest trustworthy timestamp among
			// contributing reports; exposure scan times remain per container.
			for rk := range reportKeysForFinding[k] {
				if rep, ok := snap.Data.Reports[rk]; ok {
					if rep.ScanTime != nil {
						fm.lastScan = updateMaxTime(fm.lastScan, rep.ScanTime)
					} else if rep.ReportTime != nil {
						fm.lastScan = updateMaxTime(fm.lastScan, rep.ReportTime)
					}
				}
			}
			fm.searchText = strings.ToLower(strings.Join([]string{
				fm.Advisory.DisplayID, fm.Advisory.Key,
				strings.Join(fm.Candidate.RelatedIDs, " "),
				fm.Package.Name, fm.Package.InstalledVersion, fm.Package.PackageType,
				fm.Package.PURL, fm.Package.CanonicalKey,
			}, "\x00"))
			b.findings[fid] = fm
			img.Findings = append(img.Findings, fm)
		}
		sort.SliceStable(img.Findings, func(i, j int) bool { return img.Findings[i].ID < img.Findings[j].ID })
		img.TagsList = make([]string, 0, len(img.Tags))
		for tag := range img.Tags {
			img.TagsList = append(img.TagsList, tag)
		}
		sort.Strings(img.TagsList)
		img.searchText = strings.ToLower(strings.Join(append([]string{img.Digest, img.Platform}, img.TagsList...), "\x00"))
	}

	// Build exposures from verified observations and visible image findings.
	for _, om := range b.observations {
		obs := om.obs
		if obs.Outcome != domain.OutcomeAnalyzed || obs.ImageID == "" {
			continue
		}
		img := b.images[obs.ImageID]
		if img == nil {
			continue
		}
		for _, fm := range img.Findings {
			var inUse *bool
			if obs.HasRelevantDecision {
				v := obs.RelevantFindingKeys[fm.Candidate.Key]
				inUse = &v
			}
			expID := domain.OpaqueID("exp_", strings.Join([]string{"exposure", b.clusterID, obs.ID, fm.ID}, "|"))
			exp := &exposureModel{
				ID: expID, Obs: om, Finding: fm, ImageID: obs.ImageID,
				WorkloadID: obs.Target.ID, Target: om.target,
				ContainerID: obs.ID, ContainerName: obs.ContainerName,
				InUse: inUse, LastScan: domain.TimePtrPtr(obs.ScanTime),
			}
			var parts []string
			parts = append(parts, fm.searchText, strings.ToLower(om.target.Name), strings.ToLower(om.target.Kind))
			if om.target.Namespace != nil {
				parts = append(parts, strings.ToLower(*om.target.Namespace))
			}
			parts = append(parts, img.searchText)
			if obs.ImageReference != "" {
				parts = append(parts, strings.ToLower(obs.ImageReference))
			}
			exp.searchText = strings.Join(parts, "\x00")
			b.exposures = append(b.exposures, exp)
		}
	}
	for _, wb := range b.workloads {
		for id := range wb.Images {
			wb.ImageList = append(wb.ImageList, id)
		}
		sort.Strings(wb.ImageList)
		wb.Coverage = coverageForObs(wb.Observations)
		wb.Measured = wb.Analyzed > 0
		if wb.Analyzed == len(wb.Observations) && wb.Analyzed > 0 {
			wb.Association = "verified"
		} else if wb.Analyzed > 0 {
			wb.Association = "partial"
		} else {
			wb.Association = "unresolved"
		}
	}
	// Base partial state includes scoped gaps and non-analyzed observations.
	if len(b.observations) == 0 {
		b.empty = true
	}
	for _, om := range b.observations {
		if om.obs.Outcome != domain.OutcomeAnalyzed {
			b.partial = true
		}
	}
	if hasScopedGap(snap.Gaps, scope, inv) {
		b.partial = true
	}
	b.revision = b.computeRevision()
	return b
}

func appendUnique(in []string, v string) []string {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}

func coverageForObs(obs []*obsModel) dto.Coverage {
	cov := dto.Coverage{Basis: "observed-container-records"}
	for _, om := range obs {
		cov.Observed++
		switch om.obs.Outcome {
		case domain.OutcomeAnalyzed:
			cov.Analyzed++
		case domain.OutcomePending:
			cov.Pending++
		case domain.OutcomeUnsupported:
			cov.Unsupported++
		case domain.OutcomeFailed:
			cov.Failed++
		default:
			cov.Unresolved++
		}
	}
	if cov.Observed > 0 {
		v := domain.RoundPercent(100 * float64(cov.Analyzed) / float64(cov.Observed))
		cov.CoveragePercent = &v
	}
	return cov
}

func (b *vulnBase) coverage() dto.Coverage {
	return coverageForObs(b.observations)
}

func (b *vulnBase) omittedMatches() int {
	total := 0
	keys := make([]string, 0, len(b.reportKeys))
	for k := range b.reportKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if rep, ok := b.snap.Data.Reports[k]; ok {
			total += rep.OmittedMatches
		}
	}
	return total
}

func (b *vulnBase) computedOmittedMatches() int { return b.omittedMatches() }

func (b *vulnBase) warnings(cov dto.Coverage, omitted int) []dto.Warning {
	list := baseSourceWarnings(b.snap.Warnings, b.inv)
	if cov.Pending > 0 {
		list = appendWarning(list, "pending_records", "Some container scan records are still pending.", countPtr(cov.Pending))
	}
	if cov.Unsupported > 0 {
		list = appendWarning(list, "unsupported_schema", "Some scan records use an unsupported schema.", countPtr(cov.Unsupported))
	}
	if cov.Failed > 0 {
		list = appendWarning(list, "failed_records", "Some scan records failed.", countPtr(cov.Failed))
	}
	if cov.Unresolved > 0 {
		list = appendWarning(list, "unresolved_records", "Some container associations are unresolved.", countPtr(cov.Unresolved))
	}
	if omitted > 0 {
		list = appendWarning(list, "omitted_matches", "Some invalid match records were omitted.", countPtr(omitted))
	}
	if b.partial {
		list = appendWarning(list, "partial_data", "Some visible observations are incomplete or unresolved.", nil)
	}
	return capWarnings(list)
}

func countPtr(v int) *int { x := v; return &x }

func (b *vulnBase) computeRevision() string {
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
	add(schemaRulesVersion, "vulnerabilities", b.clusterID, strings.Join(scopeParts(b.scope), ","))
	add(strings.Join(b.inv.Namespaces, ","), strings.Join(b.inv.Kinds, ","))
	for _, om := range b.observations {
		addJSON(om.obs)
	}
	keys := make([]string, 0, len(b.reportKeys))
	for k := range b.reportKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if rep, ok := b.snap.Data.Reports[k]; ok {
			addJSON(rep)
		}
	}
	return "rev_" + hex.EncodeToString(h.Sum(nil)[:24])
}

func (b *vulnBase) exposureForFinding(exp *exposureModel) bool { return exp != nil }

func exposureMatches(exp *exposureModel, f vulnFilter) bool {
	if f.severity != nil && !f.severity[exp.Finding.severity] {
		return false
	}
	if !triMatches(f.fixable, exp.Finding.Candidate.Fixable) {
		return false
	}
	if !triMatches(f.inUse, exp.InUse) {
		return false
	}
	if f.imageID != "" && exp.ImageID != f.imageID {
		return false
	}
	if f.workloadID != "" && exp.WorkloadID != f.workloadID {
		return false
	}
	if f.advisoryID != "" && exp.Finding.Advisory.ID != f.advisoryID {
		return false
	}
	if f.packageID != "" && exp.Finding.Package.ID != f.packageID {
		return false
	}
	if f.searchFold != "" && !strings.Contains(exp.searchText, f.searchFold) {
		return false
	}
	return true
}

func filterExposures(in []*exposureModel, f vulnFilter, ignoreSeverity bool) []*exposureModel {
	local := f
	if ignoreSeverity {
		local.severity = nil
	}
	out := make([]*exposureModel, 0)
	for _, exp := range in {
		if exposureMatches(exp, local) {
			out = append(out, exp)
		}
	}
	return out
}

func computeFindingCounts(exposures []*exposureModel) dto.FindingCounts {
	var out dto.FindingCounts
	adv := map[string]bool{}
	pkgVariants := map[string]bool{}
	findings := map[string]*findingModel{}
	exposureIDs := map[string]bool{}
	images := map[string]bool{}
	workloads := map[string]bool{}
	for _, exp := range exposures {
		fm := exp.Finding
		adv[fm.Advisory.Key] = true
		pkgVariants[fm.Advisory.Key+"|"+fm.Package.CanonicalKey] = true
		findings[fm.ID] = fm
		exposureIDs[exp.ID] = true
		images[fm.ImageID] = true
		workloads[exp.WorkloadID] = true
	}
	out.UniqueAdvisories = len(adv)
	out.PackageVariants = len(pkgVariants)
	out.ImageFindings = len(findings)
	out.Exposures = len(exposureIDs)
	out.AffectedImages = len(images)
	out.AffectedWorkloads = len(workloads)
	for _, fm := range findings {
		switch fm.severity {
		case domain.SeverityCritical:
			out.Severity.Critical++
		case domain.SeverityHigh:
			out.Severity.High++
		case domain.SeverityMedium:
			out.Severity.Medium++
		case domain.SeverityLow:
			out.Severity.Low++
		case domain.SeverityNegligible:
			out.Severity.Negligible++
		default:
			out.Severity.Unknown++
		}
		if fm.Candidate.Fixable == nil {
			out.Fixes.Unknown++
		} else if *fm.Candidate.Fixable {
			out.Fixes.Available++
		} else {
			out.Fixes.Unavailable++
		}
	}
	return out
}

func pageBounds[T any](items []T, limit, offset int) ([]T, int) {
	total := len(items)
	if offset >= total {
		return []T{}, total
	}
	if offset < 0 {
		offset = 0
	}
	end := offset + limit
	if end > total {
		end = total
	}
	out := make([]T, end-offset)
	copy(out, items[offset:end])
	return out, total
}

func resolveSort(requested, def string, allowed map[string]bool) (string, *Error) {
	if requested == "" {
		requested = def
	}
	if !allowed[requested] {
		return "", ErrInvalidFilter("Unsupported sort value.")
	}
	return requested, nil
}

func compareStrings(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareFloat(a, b *float64, desc bool) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return 1
	}
	if b == nil {
		return -1
	}
	if *a == *b {
		return 0
	}
	if *a < *b {
		if desc {
			return 1
		}
		return -1
	}
	if desc {
		return -1
	}
	return 1
}

func compareIntOpt(a, b *int, desc bool) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return 1
	}
	if b == nil {
		return -1
	}
	if *a == *b {
		return 0
	}
	if *a < *b {
		if desc {
			return 1
		}
		return -1
	}
	if desc {
		return -1
	}
	return 1
}

func compareTimeOpt(a, b *time.Time, desc bool) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return 1
	}
	if b == nil {
		return -1
	}
	if a.Equal(*b) {
		return 0
	}
	if a.Before(*b) {
		if desc {
			return 1
		}
		return -1
	}
	if desc {
		return -1
	}
	return 1
}

func compareRank(a, b domain.Severity, desc bool) int {
	ra, rb := a.Rank(), b.Rank()
	if ra == rb {
		return 0
	}
	if ra < rb {
		if desc {
			return 1
		}
		return -1
	}
	if desc {
		return -1
	}
	return 1
}
