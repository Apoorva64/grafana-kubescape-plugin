// Package api contains the transport layer for the plugin's /v1 resource API.
// DTOs match docs/kubescape-security.openapi.yaml. Required nullable fields use
// pointers without omitempty so they always encode as null when absent.
package dto

// Enumerations from the OpenAPI contract.
const (
	SeverityCritical   = "Critical"
	SeverityHigh       = "High"
	SeverityMedium     = "Medium"
	SeverityLow        = "Low"
	SeverityNegligible = "Negligible"
	SeverityUnknown    = "Unknown"

	OutcomeAnalyzed    = "analyzed"
	OutcomePending     = "pending"
	OutcomeUnsupported = "unsupported"
	OutcomeFailed      = "failed"
	OutcomeUnresolved  = "unresolved"

	ResultPassed        = "passed"
	ResultFailed        = "failed"
	ResultSkipped       = "skipped"
	ResultExcepted      = "excepted"
	ResultIndeterminate = "indeterminate"
	ResultNoData        = "no_data"

	EvaluationPassed   = "passed"
	EvaluationFailed   = "failed"
	EvaluationSkipped  = "skipped"
	EvaluationExcepted = "excepted"
	EvaluationOther    = "other"

	EvidencePending     = "pending"
	EvidenceUnavailable = "unavailable"
	EvidenceWithheld    = "withheld"
	EvidenceDisabled    = "disabled"
	EvidenceReady       = "ready"

	StateReady   = "ready"
	StatePartial = "partial"
	StateEmpty   = "empty"
	StateStale   = "stale"

	ScanAgeCurrent = "current"
	ScanAgeOld     = "old"
	ScanAgeMixed   = "mixed"
	ScanAgeUnknown = "unknown"

	DomainVulnerabilities = "vulnerabilities"
	DomainCompliance      = "compliance"

	ErrorInvalidRequest     = "invalid_request"
	ErrorInvalidFilter      = "invalid_filter"
	ErrorUnauthenticated    = "unauthenticated"
	ErrorForbidden          = "forbidden"
	ErrorNotFound           = "not_found"
	ErrorMethodNotAllowed   = "method_not_allowed"
	ErrorRevisionChanged    = "revision_changed"
	ErrorRequestTooLarge    = "request_too_large"
	ErrorURITooLong         = "uri_too_long"
	ErrorResponseTooLarge   = "response_too_large"
	ErrorRateLimited        = "rate_limited"
	ErrorInternal           = "internal_error"
	ErrorInitializing       = "initializing"
	ErrorSyncUnavailable    = "sync_unavailable"
	ErrorSourceAccessDenied = "source_access_denied"
	ErrorInvalidConfig      = "invalid_config"
	ErrorQueryTimeout       = "query_timeout"
)

type SeverityCounts struct {
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Negligible int `json:"negligible"`
	Unknown    int `json:"unknown"`
}

type FixCounts struct {
	Available   int `json:"available"`
	Unavailable int `json:"unavailable"`
	Unknown     int `json:"unknown"`
}

type FindingCounts struct {
	UniqueAdvisories  int            `json:"uniqueAdvisories"`
	PackageVariants   int            `json:"packageVariants"`
	ImageFindings     int            `json:"imageFindings"`
	Exposures         int            `json:"exposures"`
	AffectedImages    int            `json:"affectedImages"`
	AffectedWorkloads int            `json:"affectedWorkloads"`
	Severity          SeverityCounts `json:"severity"`
	Fixes             FixCounts      `json:"fixes"`
}

type EvaluationCounts struct {
	Passed   int `json:"passed"`
	Failed   int `json:"failed"`
	Skipped  int `json:"skipped"`
	Excepted int `json:"excepted"`
	Other    int `json:"other"`
	Total    int `json:"total"`
}

type Coverage struct {
	Basis           string   `json:"basis"`
	Observed        int      `json:"observed"`
	Analyzed        int      `json:"analyzed"`
	Pending         int      `json:"pending"`
	Unsupported     int      `json:"unsupported"`
	Failed          int      `json:"failed"`
	Unresolved      int      `json:"unresolved"`
	CoveragePercent *float64 `json:"coveragePercent"`
}

type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Count   *int   `json:"count"`
}

type Meta struct {
	Domain            string    `json:"domain"`
	Revision          string    `json:"revision"`
	CatalogRevision   *string   `json:"catalogRevision"`
	State             string    `json:"state"`
	Refreshing        bool      `json:"refreshing"`
	ScanAge           string    `json:"scanAge"`
	LastScanAt        *string   `json:"lastScanAt"`
	OldestScanAt      *string   `json:"oldestScanAt"`
	UnknownScanTimes  int       `json:"unknownScanTimes"`
	LastSyncAt        *string   `json:"lastSyncAt"`
	LastSyncAttemptAt *string   `json:"lastSyncAttemptAt"`
	GeneratedAt       string    `json:"generatedAt"`
	Warnings          []Warning `json:"warnings"`
}

type ErrorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"requestId"`
}

type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

type DataResponse[T any] struct {
	Meta Meta `json:"meta"`
	Data T    `json:"data"`
}

type Page[T any] struct {
	Meta   Meta `json:"meta"`
	Total  int  `json:"total"`
	Limit  int  `json:"limit"`
	Offset int  `json:"offset"`
	Items  []T  `json:"items"`
}

// Vulnerability DTOs.

type Cvss struct {
	BaseScore float64 `json:"baseScore"`
	Version   *string `json:"version"`
	Vector    *string `json:"vector"`
	Source    *string `json:"source"`
}

type Package struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	InstalledVersion *string `json:"installedVersion"`
	PackageType      *string `json:"packageType"`
	PURL             *string `json:"purl"`
}

type VulnerabilitySummary struct {
	ClusterName     string          `json:"clusterName"`
	Counts          *FindingCounts  `json:"counts"`
	SeverityChoices *SeverityCounts `json:"severityChoices"`
	Coverage        Coverage        `json:"coverage"`
	OmittedMatches  int             `json:"omittedMatches"`
}

type Advisory struct {
	ID                  string    `json:"id"`
	DisplayID           string    `json:"displayId"`
	Aliases             []string  `json:"aliases"`
	Severity            string    `json:"severity"`
	CVSS                *Cvss     `json:"cvss"`
	PackageCount        int       `json:"packageCount"`
	Findings            int       `json:"findings"`
	AffectedImages      int       `json:"affectedImages"`
	AffectedWorkloads   int       `json:"affectedWorkloads"`
	Fixes               FixCounts `json:"fixes"`
	LastScanAt          *string   `json:"lastScanAt"`
	ConflictingEvidence bool      `json:"conflictingEvidence"`
}

type AdvisoryDetail struct {
	Advisory
	Description      *string  `json:"description"`
	References       []string `json:"references"`
	RelatedIds       []string `json:"relatedIds"`
	EPSS             *float64 `json:"epss"`
	Exploitable      *bool    `json:"exploitable"`
	PreviewTruncated bool     `json:"previewTruncated"`
}

type PackageVariant struct {
	Package           Package   `json:"package"`
	AffectedImages    int       `json:"affectedImages"`
	AffectedWorkloads int       `json:"affectedWorkloads"`
	Fixes             FixCounts `json:"fixes"`
	Severity          string    `json:"severity"`
}

type PackageDetail struct {
	Package    Package       `json:"package"`
	Counts     FindingCounts `json:"counts"`
	LastScanAt *string       `json:"lastScanAt"`
}

type Target struct {
	ID         string  `json:"id"`
	Kind       string  `json:"kind"`
	Namespace  *string `json:"namespace"`
	Name       string  `json:"name"`
	APIGroup   *string `json:"apiGroup"`
	APIVersion *string `json:"apiVersion"`
}

type Image struct {
	ID             string        `json:"id"`
	Digest         string        `json:"digest"`
	Tags           []string      `json:"tags"`
	TagCount       int           `json:"tagCount"`
	NamespaceCount int           `json:"namespaceCount"`
	WorkloadCount  int           `json:"workloadCount"`
	Counts         FindingCounts `json:"counts"`
	LastScanAt     *string       `json:"lastScanAt"`
}

type ImageDetail struct {
	Image
	Platform         *string `json:"platform"`
	DigestType       string  `json:"digestType"`
	ScanID           *string `json:"scanId"`
	PreviewTruncated bool    `json:"previewTruncated"`
}

type Workload struct {
	ID                string         `json:"id"`
	Target            Target         `json:"target"`
	ContainerCount    int            `json:"containerCount"`
	ImageCount        int            `json:"imageCount"`
	Counts            *FindingCounts `json:"counts"`
	Coverage          Coverage       `json:"coverage"`
	LastScanAt        *string        `json:"lastScanAt"`
	AssociationStatus string         `json:"associationStatus"`
}

type WorkloadDetail struct {
	Workload
	ImagePreview     []string `json:"imagePreview"`
	Reasons          []string `json:"reasons"`
	PreviewTruncated bool     `json:"previewTruncated"`
}

type ContainerObservation struct {
	ID                string  `json:"id"`
	WorkloadID        string  `json:"workloadId"`
	Name              string  `json:"name"`
	ContainerClass    *string `json:"containerClass"`
	ImageID           *string `json:"imageId"`
	ImageReference    *string `json:"imageReference"`
	Outcome           string  `json:"outcome"`
	AssociationStatus string  `json:"associationStatus"`
	FindingCount      *int    `json:"findingCount"`
	Reason            *string `json:"reason"`
	LastScanAt        *string `json:"lastScanAt"`
}

type Finding struct {
	ID                  string   `json:"id"`
	ImageID             string   `json:"imageId"`
	AdvisoryID          string   `json:"advisoryId"`
	AdvisoryLabel       string   `json:"advisoryLabel"`
	Package             Package  `json:"package"`
	Severity            string   `json:"severity"`
	CVSS                *Cvss    `json:"cvss"`
	Fixable             *bool    `json:"fixable"`
	FixState            *string  `json:"fixState"`
	FixedVersions       []string `json:"fixedVersions"`
	LocationCount       int      `json:"locationCount"`
	AffectedWorkloads   int      `json:"affectedWorkloads"`
	ConflictingEvidence bool     `json:"conflictingEvidence"`
	VersionsTruncated   bool     `json:"versionsTruncated"`
	LastScanAt          *string  `json:"lastScanAt"`
}

type Exposure struct {
	ID            string  `json:"id"`
	Workload      Target  `json:"workload"`
	ContainerID   string  `json:"containerId"`
	ContainerName string  `json:"containerName"`
	FindingID     string  `json:"findingId"`
	ImageID       string  `json:"imageId"`
	AdvisoryID    string  `json:"advisoryId"`
	PackageID     string  `json:"packageId"`
	Severity      string  `json:"severity"`
	InUse         *bool   `json:"inUse"`
	LastScanAt    *string `json:"lastScanAt"`
}

type Namespace struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Counts     *FindingCounts `json:"counts"`
	Coverage   Coverage       `json:"coverage"`
	LastScanAt *string        `json:"lastScanAt"`
}

type Diagnostic struct {
	ID            string  `json:"id"`
	Outcome       string  `json:"outcome"`
	Target        *Target `json:"target"`
	ContainerName *string `json:"containerName"`
	Reason        string  `json:"reason"`
	ObservedAt    *string `json:"observedAt"`
	Action        *string `json:"action"`
}

type Rank struct {
	ID            string         `json:"id"`
	Label         string         `json:"label"`
	GroupBy       string         `json:"groupBy"`
	ImageFindings int            `json:"imageFindings"`
	Severity      SeverityCounts `json:"severity"`
}

type Choice struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Compliance DTOs.

type Score struct {
	ScoreSource             string   `json:"scoreSource"`
	ObservedScore           *float64 `json:"observedScore"`
	UpstreamComplianceScore *float64 `json:"upstreamComplianceScore"`
	FullyPassedPercent      *float64 `json:"fullyPassedPercent"`
	CatalogControls         *int     `json:"catalogControls"`
	ObservedControls        int      `json:"observedControls"`
	EvaluatedControls       int      `json:"evaluatedControls"`
	FullyPassedControls     int      `json:"fullyPassedControls"`
	FailedControls          int      `json:"failedControls"`
	SkippedOnlyControls     int      `json:"skippedOnlyControls"`
	NoDataControls          int      `json:"noDataControls"`
	UnscoredControls        int      `json:"unscoredControls"`
	FailedEvaluations       int      `json:"failedEvaluations"`
	FailedResources         int      `json:"failedResources"`
	ControlCoveragePercent  *float64 `json:"controlCoveragePercent"`
}

type EvidenceCounts struct {
	Ready       int `json:"ready"`
	Pending     int `json:"pending"`
	Withheld    int `json:"withheld"`
	Unavailable int `json:"unavailable"`
	Disabled    int `json:"disabled"`
}

type ComplianceSummary struct {
	ClusterName              string          `json:"clusterName"`
	SelectedFramework        *string         `json:"selectedFramework"`
	Score                    *Score          `json:"score"`
	FailedBySeverity         *SeverityCounts `json:"failedBySeverity"`
	ObservedResources        int             `json:"observedResources"`
	ResourcesWithEvaluations int             `json:"resourcesWithEvaluations"`
	UnmappedControlCount     int             `json:"unmappedControlCount"`
	Evidence                 EvidenceCounts  `json:"evidence"`
}

type Framework struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Score           Score  `json:"score"`
	CatalogRevision string `json:"catalogRevision"`
}

type Control struct {
	ID                 string           `json:"id"`
	Name               string           `json:"name"`
	Severity           string           `json:"severity"`
	Status             string           `json:"status"`
	ObservedScore      *float64         `json:"observedScore"`
	Resources          EvaluationCounts `json:"resources"`
	FrameworkIDs       []string         `json:"frameworkIds"`
	RemediationSummary *string          `json:"remediationSummary"`
}

type ControlDetail struct {
	Control
	NameSource  string   `json:"nameSource"`
	Description *string  `json:"description"`
	References  []string `json:"references"`
}

type Resource struct {
	ID                  string           `json:"id"`
	Target              Target           `json:"target"`
	Status              string           `json:"status"`
	Controls            EvaluationCounts `json:"controls"`
	FailedBySeverity    SeverityCounts   `json:"failedBySeverity"`
	ObservedPassPercent *float64         `json:"observedPassPercent"`
	LastScanAt          *string          `json:"lastScanAt"`
	EvidenceState       string           `json:"evidenceState"`
}

type ResourceDetail struct {
	Resource
	RelatedTargets   []Target `json:"relatedTargets"`
	PreviewTruncated bool     `json:"previewTruncated"`
}

type Evaluation struct {
	ID            string  `json:"id"`
	ControlID     string  `json:"controlId"`
	Resource      Target  `json:"resource"`
	Status        string  `json:"status"`
	Severity      string  `json:"severity"`
	SubStatus     *string `json:"subStatus"`
	EvidenceState string  `json:"evidenceState"`
	LastScanAt    *string `json:"lastScanAt"`
}

type Evidence struct {
	ID           string  `json:"id"`
	EvaluationID string  `json:"evaluationId"`
	RuleName     *string `json:"ruleName"`
	FailedPath   *string `json:"failedPath"`
	FixPath      *string `json:"fixPath"`
	Guidance     *string `json:"guidance"`
	Source       string  `json:"source"`
	Withheld     bool    `json:"withheld"`
}

// Operational DTOs.

type SourceStatus struct {
	Resource        string  `json:"resource"`
	Available       bool    `json:"available"`
	Required        bool    `json:"required"`
	VersionMode     string  `json:"versionMode"`
	LastInventoryAt *string `json:"lastInventoryAt"`
	Pending         int     `json:"pending"`
	ErrorCode       *string `json:"errorCode"`
}

type SyncDomain struct {
	Domain            string    `json:"domain"`
	State             string    `json:"state"`
	LastSyncAt        *string   `json:"lastSyncAt"`
	LastSyncAttemptAt *string   `json:"lastSyncAttemptAt"`
	Refreshing        bool      `json:"refreshing"`
	Pending           int       `json:"pending"`
	IntervalSeconds   int       `json:"intervalSeconds"`
	Warnings          []Warning `json:"warnings"`
}

type SyncProgress struct {
	Active    bool   `json:"active"`
	Phase     string `json:"phase"`
	Completed int    `json:"completed"`
	Total     int    `json:"total"`
	Percent   int    `json:"percent"`
}

type Status struct {
	GeneratedAt       string         `json:"generatedAt"`
	ReplicaID         string         `json:"replicaId"`
	ProfileID         string         `json:"profileId"`
	ClusterName       string         `json:"clusterName"`
	ConnectionMode    string         `json:"connectionMode"`
	OperatorNamespace string         `json:"operatorNamespace"`
	KubernetesVersion *string        `json:"kubernetesVersion"`
	Reachable         *bool          `json:"reachable"`
	CheckedAt         *string        `json:"checkedAt"`
	Sources           []SourceStatus `json:"sources"`
	Domains           []SyncDomain   `json:"domains"`
	Progress          SyncProgress   `json:"progress"`
}

type SyncStatus struct {
	GeneratedAt         string         `json:"generatedAt"`
	ReplicaID           string         `json:"replicaId"`
	Domains             []SyncDomain   `json:"domains"`
	Sources             []SourceStatus `json:"sources"`
	OrphanedReports     *int           `json:"orphanedReports"`
	UnattributedRecords *int           `json:"unattributedRecords"`
	Progress            SyncProgress   `json:"progress"`
}

type SyncAccepted struct {
	ReplicaID        string `json:"replicaId"`
	RequestID        string `json:"requestId"`
	Coalesced        bool   `json:"coalesced"`
	PollAfterSeconds int    `json:"pollAfterSeconds"`
}

type ScanCronJob struct {
	Name               string  `json:"name"`
	Namespace          string  `json:"namespace"`
	ScanType           string  `json:"scanType"`
	Schedule           string  `json:"schedule"`
	TimeZone           *string `json:"timeZone"`
	Suspend            bool    `json:"suspend"`
	Active             int     `json:"active"`
	LastScheduleTime   *string `json:"lastScheduleTime"`
	LastSuccessfulTime *string `json:"lastSuccessfulTime"`
	LatestJobName      *string `json:"latestJobName"`
	LatestJobStatus    *string `json:"latestJobStatus"`
	LatestJobReason    *string `json:"latestJobReason"`
	LatestJobMessage   *string `json:"latestJobMessage"`
	LatestJobTime      *string `json:"latestJobTime"`
}

type ScanJob struct {
	Name            string  `json:"name"`
	Namespace       string  `json:"namespace"`
	CronJobName     *string `json:"cronJobName"`
	ScanType        string  `json:"scanType"`
	Status          string  `json:"status"`
	Reason          *string `json:"reason"`
	Message         *string `json:"message"`
	CreatedAt       *string `json:"createdAt"`
	StartTime       *string `json:"startTime"`
	CompletionTime  *string `json:"completionTime"`
	DurationSeconds *int    `json:"durationSeconds"`
	Active          int     `json:"active"`
	Succeeded       int     `json:"succeeded"`
	Failed          int     `json:"failed"`
}

type ScanStatus struct {
	GeneratedAt string        `json:"generatedAt"`
	Namespace   string        `json:"namespace"`
	CronJobs    []ScanCronJob `json:"cronJobs"`
	Jobs        []ScanJob     `json:"jobs"`
}

// Named page aliases used by handlers and tests.
type (
	AdvisoryPage             = Page[Advisory]
	PackageVariantPage       = Page[PackageVariant]
	ImagePage                = Page[Image]
	WorkloadPage             = Page[Workload]
	ContainerObservationPage = Page[ContainerObservation]
	FindingPage              = Page[Finding]
	ExposurePage             = Page[Exposure]
	NamespacePage            = Page[Namespace]
	DiagnosticPage           = Page[Diagnostic]
	RankPage                 = Page[Rank]
	ChoicePage               = Page[Choice]
	FrameworkPage            = Page[Framework]
	ControlPage              = Page[Control]
	ResourcePage             = Page[Resource]
	EvaluationPage           = Page[Evaluation]
	EvidencePage             = Page[Evidence]
)

type (
	VulnerabilitySummaryResponse = DataResponse[VulnerabilitySummary]
	AdvisoryDetailResponse       = DataResponse[AdvisoryDetail]
	PackageDetailResponse        = DataResponse[PackageDetail]
	ImageDetailResponse          = DataResponse[ImageDetail]
	WorkloadDetailResponse       = DataResponse[WorkloadDetail]
	ComplianceSummaryResponse    = DataResponse[ComplianceSummary]
	ControlDetailResponse        = DataResponse[ControlDetail]
	ResourceDetailResponse       = DataResponse[ResourceDetail]
)
