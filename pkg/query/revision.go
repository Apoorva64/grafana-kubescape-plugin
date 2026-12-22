package query

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/policy"
)

const schemaRulesVersion = "kubescape-security-api-v1-rules-1"

type revisionHasher struct {
	h interface {
		Write([]byte) (int, error)
	}
}

func newRevisionHasher() *revisionHasher {
	return &revisionHasher{h: sha256.New()}
}

func (r *revisionHasher) add(parts ...string) {
	for _, p := range parts {
		_, _ = r.h.Write([]byte(p))
		_, _ = r.h.Write([]byte{0})
	}
}

func (r *revisionHasher) addJSON(v any) {
	raw, _ := json.Marshal(v)
	_, _ = r.h.Write(raw)
	_, _ = r.h.Write([]byte{0})
}

func (r *revisionHasher) token() string {
	sum := r.h.(interface{ Sum([]byte) []byte }).Sum(nil)
	return "rev_" + hex.EncodeToString(sum[:24])
}

func scopeParts(scope *policy.Scope) []string {
	names := append([]string(nil), scope.Namespaces...)
	sort.Strings(names)
	return []string{
		scope.ClusterID,
		scope.ProfileID,
		scope.PolicyGeneration,
		scope.Role,
		strings.Join(names, ","),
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

func contentTokenFor(parts ...string) string {
	return domain.ContentToken("rev_", parts...)
}
