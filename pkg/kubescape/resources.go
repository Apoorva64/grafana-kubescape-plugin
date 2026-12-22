// Package kubescape is the read-only Kubescape Storage adapter.
package kubescape

import (
	"fmt"
	"net/url"
)

const (
	StorageGroup   = "spdx.softwarecomposition.kubescape.io"
	StorageVersion = "v1beta1"
)

type Source string

const (
	SourceVMS  Source = "vulnerabilitymanifestsummaries"
	SourceVM   Source = "vulnerabilitymanifests"
	SourceWCSS Source = "workloadconfigurationscansummaries"
	SourceWCS  Source = "workloadconfigurationscans"
	SourceVS   Source = "vulnerabilitysummaries"
	SourceCSS  Source = "configurationscansummaries"
)

type ResourceSpec struct {
	Source     Source
	Resource   string
	Kind       string
	Namespaced bool
	Required   bool
	Domain     string
}

var Resources = []ResourceSpec{
	{Source: SourceVMS, Resource: "vulnerabilitymanifestsummaries", Kind: "VulnerabilityManifestSummary", Namespaced: true, Required: true, Domain: "vulnerabilities"},
	{Source: SourceVM, Resource: "vulnerabilitymanifests", Kind: "VulnerabilityManifest", Namespaced: true, Required: true, Domain: "vulnerabilities"},
	{Source: SourceWCSS, Resource: "workloadconfigurationscansummaries", Kind: "WorkloadConfigurationScanSummary", Namespaced: true, Required: true, Domain: "compliance"},
	{Source: SourceWCS, Resource: "workloadconfigurationscans", Kind: "WorkloadConfigurationScan", Namespaced: true, Required: false, Domain: "compliance"},
	{Source: SourceVS, Resource: "vulnerabilitysummaries", Kind: "VulnerabilitySummary", Namespaced: false, Required: false, Domain: "vulnerabilities"},
	{Source: SourceCSS, Resource: "configurationscansummaries", Kind: "ConfigurationScanSummary", Namespaced: false, Required: false, Domain: "compliance"},
}

func ResourceBySource(s Source) (ResourceSpec, bool) {
	for _, r := range Resources {
		if r.Source == s {
			return r, true
		}
	}
	return ResourceSpec{}, false
}

func (r ResourceSpec) APIPath() string {
	return fmt.Sprintf("/apis/%s/%s", StorageGroup, StorageVersion)
}

func (r ResourceSpec) CollectionPath(namespace string) string {
	if r.Namespaced && namespace != "" {
		return fmt.Sprintf("%s/namespaces/%s/%s", r.APIPath(), url.PathEscape(namespace), r.Resource)
	}
	return fmt.Sprintf("%s/%s", r.APIPath(), r.Resource)
}

func (r ResourceSpec) ObjectPath(namespace, name string) string {
	return r.CollectionPath(namespace) + "/" + url.PathEscape(name)
}
