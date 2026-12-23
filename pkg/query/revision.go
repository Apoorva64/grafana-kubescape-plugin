package query

import (
	"sort"
	"strings"

	"github.com/myorg/backend/pkg/policy"
)

const schemaRulesVersion = "kubescape-security-api-v1-rules-1"

func scopeParts(scope *policy.Scope) []string {
	names := append([]string(nil), scope.Namespaces...)
	sort.Strings(names)
	return []string{
		scope.ClusterID,
		scope.ProfileID,
		scope.PolicyGeneration,
		scope.Role,
		strings.Join(names, ","),
		boolString(scope.AllNamespaces),
		boolString(scope.ClusterScoped),
		boolString(scope.Unrestricted),
		boolString(scope.Operate),
		boolString(scope.RequestedLimited),
	}
}

func boolString(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func revisionErrorIfChanged(base, supplied string) *Error {
	if supplied != "" && supplied != base {
		return ErrRevisionChanged()
	}
	return nil
}
