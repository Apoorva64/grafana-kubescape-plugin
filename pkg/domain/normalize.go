package domain

import (
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Raw match decoded from a Kubescape storage payload.
type RawCVSS struct {
	BaseScore float64
	HasScore  bool
	Version   string
	Vector    string
}

type RawMatch struct {
	VulnID       string
	Namespace    string
	SeverityRaw  string
	Description  string
	DataSource   string
	URLs         []string
	RelatedIDs   []string
	CVSS         []RawCVSS
	FixState     string
	FixVersions  []string
	ArtifactName string
	ArtifactType string
	ArtifactVer  string
	PURL         string
	Locations    []string
}

type AdvisoryIdentity struct {
	ID        string
	Key       string
	DisplayID string
}

func AdvisoryIdentityFor(clusterID, namespace, vulnID string) (AdvisoryIdentity, bool) {
	id := strings.TrimSpace(vulnID)
	if id == "" || len(id) > 256 || !safeText(id) {
		return AdvisoryIdentity{}, false
	}
	if cvePattern.MatchString(id) {
		display := strings.ToUpper(id)
		key := "cve:" + display
		return AdvisoryIdentity{ID: OpaqueID("adv_", "advisory|"+clusterID+"|"+key), Key: key, DisplayID: display}, true
	}
	provider := strings.ToLower(strings.TrimSpace(namespace))
	if provider == "" {
		provider = "provider"
	}
	display := id
	key := provider + ":" + display
	return AdvisoryIdentity{ID: OpaqueID("adv_", "advisory|"+clusterID+"|"+key), Key: key, DisplayID: display}, true
}

var (
	purlPattern = regexp.MustCompile(`^pkg:[a-z0-9][a-z0-9.+-]*/[^\s@]+@[^\s?#]+`)
	safeTokenRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+~-]*$`)
)

func safeText(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func NormalizePackage(clusterID, distro string, m RawMatch) (PackageIdentity, bool) {
	name := strings.TrimSpace(m.ArtifactName)
	if name == "" || len(name) > 512 || !safeText(name) {
		return PackageIdentity{}, false
	}
	pkgType := strings.TrimSpace(m.ArtifactType)
	version := strings.TrimSpace(m.ArtifactVer)
	purl := strings.TrimSpace(m.PURL)
	validPURL := ""
	if len(purl) <= 2048 && purlPattern.MatchString(purl) && !strings.ContainsAny(purl, " \t\r\n") && safeText(purl) {
		validPURL = normalizePURL(purl)
	}
	key := ""
	if validPURL != "" {
		key = "purl|" + validPURL
	} else {
		key = strings.Join([]string{"fallback", strings.ToLower(pkgType), name, version, strings.ToLower(strings.TrimSpace(distro))}, "|")
	}
	return PackageIdentity{
		ID:               OpaqueID("pkg_", "package|"+clusterID+"|"+key),
		CanonicalKey:     key,
		Name:             name,
		InstalledVersion: version,
		PackageType:      pkgType,
		PURL:             validPURL,
	}, true
}

func normalizePURL(raw string) string {
	// Preserve qualifiers; canonicalize the type scheme to lower case only.
	i := strings.Index(raw, "pkg:")
	out := raw
	if i == 0 {
		rest := raw[4:]
		if slash := strings.Index(rest, "/"); slash > 0 {
			out = "pkg:" + strings.ToLower(rest[:slash]) + rest[slash:]
		}
	}
	return out
}

type FixEvidence struct {
	State    string
	Versions []string
	Fixable  *bool
}

func NormalizeFixState(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "fixed":
		return "fixed"
	case "not-fixed", "notfixed", "not_fixed":
		return "not-fixed"
	case "wont-fix", "wontfix", "wont_fix", "will-not-fix":
		return "wont-fix"
	default:
		return ""
	}
}

func DedupeVersions(in []string) ([]string, bool) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	truncated := false
	for _, v := range in {
		s := strings.TrimSpace(v)
		if s == "" || len(s) > 512 || !safeText(s) {
			continue
		}
		if seen[s] {
			continue
		}
		if len(out) >= 32 {
			truncated = true
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, truncated
}

// EvaluateSingleFix returns the normalized fix availability for one source match.
func EvaluateSingleFix(stateRaw string, versions []string) (*bool, string, []string, bool) {
	state := NormalizeFixState(stateRaw)
	cleanVersions, truncated := DedupeVersions(versions)
	hasVersions := len(cleanVersions) > 0
	var available bool
	switch state {
	case "fixed":
		// A recognized fixed state is available. A non-empty fixed-version list agrees.
		available = true
	case "not-fixed", "wont-fix":
		if hasVersions {
			return nil, state, cleanVersions, truncated // contradictory evidence -> unknown
		}
		available = false
	case "":
		if hasVersions {
			available = true
		} else {
			return nil, "", cleanVersions, truncated
		}
	default:
		return nil, state, cleanVersions, truncated
	}
	return BoolPtr(available), state, cleanVersions, truncated
}

// CombineFixEvidence combines normalized evidence from one or more visible sources.
func CombineFixEvidence(sources []FixEvidence) (fixable *bool, state *string, versions []string, truncated bool) {
	var states []string
	anyAvail, anyUnavail := false, false
	seenState := map[string]bool{}
	seenVer := map[string]bool{}
	srcs := append([]FixEvidence(nil), sources...)
	sort.SliceStable(srcs, func(i, j int) bool {
		ki := fixEvidenceSortKey(srcs[i])
		kj := fixEvidenceSortKey(srcs[j])
		return ki < kj
	})
	for _, src := range srcs {
		switch {
		case src.Fixable == nil:
		case *src.Fixable:
			anyAvail = true
		default:
			anyUnavail = true
		}
		if src.State != "" && !seenState[src.State] {
			seenState[src.State] = true
			states = append(states, src.State)
		}
		for _, v := range src.Versions {
			if len(versions) >= 32 {
				truncated = true
				continue
			}
			if !seenVer[v] {
				seenVer[v] = true
				versions = append(versions, v)
			}
		}
	}
	if anyAvail && !anyUnavail {
		fixable = BoolPtr(true)
	} else if anyUnavail && !anyAvail {
		fixable = BoolPtr(false)
	} else {
		fixable = nil
	}
	if len(states) > 0 {
		s := strings.Join(states, ",")
		if len(s) > 512 {
			s = truncateRunes(s, 512)
		}
		state = &s
	}
	return
}

var cvssVersionPrecedence = map[string]int{
	"3.1": 60, "3.0": 50, "4.0": 70, "2.0": 40, "2": 40, "1.0": 20,
}

// SelectCVSS selects the highest valid base score. Ties resolve by supported version
// precedence, then stable source key. Zero is a valid score.
func SelectCVSS(evidence []CvssEvidence) *Cvss {
	type cand struct {
		cv Cvss
		pr int
	}
	cands := make([]cand, 0, len(evidence))
	for _, e := range evidence {
		if math.IsNaN(e.BaseScore) || math.IsInf(e.BaseScore, 0) || e.BaseScore < 0 || e.BaseScore > 10 {
			continue
		}
		version := strings.TrimSpace(e.Version)
		if len(version) > 32 {
			version = ""
		}
		vector := strings.TrimSpace(e.Vector)
		if len(vector) > 512 {
			vector = ""
		}
		source := strings.TrimSpace(e.Source)
		if len(source) > 512 {
			source = truncateRunes(source, 512)
		}
		pr := cvssVersionPrecedence[version]
		cands = append(cands, cand{cv: Cvss{BaseScore: e.BaseScore, Version: version, Vector: vector, Source: source}, pr: pr})
	}
	if len(cands) == 0 {
		return nil
	}
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.cv.BaseScore != b.cv.BaseScore {
			return a.cv.BaseScore > b.cv.BaseScore
		}
		if a.pr != b.pr {
			return a.pr > b.pr
		}
		ka := a.cv.Version + "|" + a.cv.Source + "|" + a.cv.Vector
		kb := b.cv.Version + "|" + b.cv.Source + "|" + b.cv.Vector
		return ka < kb
	})
	out := cands[0].cv
	return &out
}

func HighestSeverity(severities []Severity) (Severity, bool) {
	best := SeverityUnknown
	conflict := false
	seen := map[Severity]bool{}
	for _, s := range severities {
		if s == "" {
			s = SeverityUnknown
		}
		seen[s] = true
		if s.Rank() > best.Rank() {
			best = s
		}
	}
	if len(seen) > 1 {
		conflict = true
	}
	return best, conflict
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

// SanitizeText bounds text by Unicode code points and strips control characters.
func SanitizeText(s string, max int) (string, bool) {
	if !safeText(s) {
		var b strings.Builder
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				b.WriteRune(' ')
				continue
			}
			b.WriteRune(r)
		}
		s = b.String()
	}
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		return truncateRunes(s, max), true
	}
	return s, false
}

var approvedHosts = []string{
	"nvd.nist.gov", "cve.org", "cve.mitre.org", "cisa.gov", "first.org", "osv.dev",
	"github.com", "gitlab.com", "snyk.io", "anchore.io", "kubescape.io", "aquasecurity.github.io",
	"apache.org", "openssl.org", "debian.org", "ubuntu.com", "canonical.com", "redhat.com",
	"oracle.com", "fedoraproject.org", "gentoo.org", "netapp.com", "suse.com", "microsoft.com",
	"w3.org", "python.org", "nodejs.org", "gnupg.org", "kernel.org", "php.net", "curl.se",
	"nginx.org", "redis.io", "postgresql.org", "mariadb.org", "mysql.com", "busybox.net",
	"gnu.org", "freedesktop.org", "imagemagick.org", "libpng.org", "zlib.net", "mbedtls.org",
	"samba.org", "openssh.com", "libssh.org", "sudo.ws", "polkit.org", "systemd.io",
	"sourceware.org", "x.org", "cpan.org", "rubygems.org", "npmjs.com", "pypi.org", "go.dev",
	"security-tracker.debian.org", "lists.apache.org", "httpd.apache.org", "tomcat.apache.org",
	"spring.io", "vmware.com", "broadcom.com", "ibm.com", "intel.com", "amd.com", "cisco.com",
}

func approvedHost(host string) bool {
	h := strings.ToLower(host)
	for _, allowed := range approvedHosts {
		if h == allowed || strings.HasSuffix(h, "."+allowed) {
			return true
		}
	}
	return false
}

// SanitizeURLs keeps bounded approved HTTPS destinations in stable source order.
func SanitizeURLs(raw []string, max int) ([]string, bool) {
	out := make([]string, 0, max)
	seen := map[string]bool{}
	truncated := false
	for _, u := range raw {
		s := strings.TrimSpace(u)
		if len(s) == 0 || len(s) > 2048 || !safeText(s) {
			continue
		}
		parsed, err := url.Parse(s)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			continue
		}
		u2 := parsed.String()
		if seen[u2] {
			continue
		}
		if !approvedHost(parsed.Hostname()) {
			continue
		}
		if len(out) >= max {
			truncated = true
			continue
		}
		seen[u2] = true
		out = append(out, u2)
	}
	return out, truncated
}

// Bracket segments accept either a numeric list index or a safe Kubernetes-style
// map key (for example metadata.labels[pod-security.kubernetes.io/enforce]).
var safePathPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+|\[(?:[0-9]+|[A-Za-z0-9_][A-Za-z0-9._/-]*)\])*$`)

// SanitizeFieldPath accepts only a field path, never a value or command.
func SanitizeFieldPath(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 || !safePathPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func SafeRuleName(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 || !safeTokenRe.MatchString(s) {
		return "", false
	}
	if strings.Contains(s, "=") || strings.Contains(s, " ") {
		return "", false
	}
	return s, true
}

func fixEvidenceSortKey(e FixEvidence) string {
	f := "unknown"
	if e.Fixable != nil {
		if *e.Fixable {
			f = "available"
		} else {
			f = "unavailable"
		}
	}
	return e.State + "|" + f + "|" + strings.Join(e.Versions, "\x1f")
}

func fixEvidenceConflict(sources []FixEvidence) bool {
	anyAvail, anyUnavail := false, false
	for _, src := range sources {
		if src.Fixable == nil {
			continue
		}
		if *src.Fixable {
			anyAvail = true
		} else {
			anyUnavail = true
		}
	}
	return anyAvail && anyUnavail
}
