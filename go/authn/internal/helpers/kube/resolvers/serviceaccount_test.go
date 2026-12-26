package resolvers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// mappingsAPI serves the mappings an apiserver has at hand (resourceVersion=0)
// apart from the current ones, which a list without it and a read by name get.
// Each maps a mapping's name to the ServiceAccount it references.
func mappingsAPI(t *testing.T, recent, current map[string]string, recentCode int) (*rest.Config, *[]string) {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	object := func(name, sa string) map[string]any {
		return map[string]any{"apiVersion": "serviceaccount.authn.krateo.io/v1alpha1", "kind": "ServiceAccount",
			"metadata": map[string]any{"name": name, "namespace": "krateo-system"},
			"spec":     map[string]any{"serviceAccountRef": map[string]any{"namespace": "apps", "name": sa}}}
	}
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, name, byName := strings.Cut(r.URL.Path, "/serviceaccounts/")
		answer := func(code int, body map[string]any) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(body)
		}
		if byName {
			asked = append(asked, "get")
			if sa, ok := current[name]; ok {
				answer(200, object(name, sa))
				return
			}
			answer(404, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404})
			return
		}
		from := current
		if r.URL.Query().Get("resourceVersion") == "0" {
			asked = append(asked, "recent")
			if recentCode != 200 {
				answer(recentCode, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": recentCode})
				return
			}
			from = recent
		} else {
			asked = append(asked, "current")
		}
		items := []any{}
		for n, sa := range from {
			items = append(items, object(n, sa))
		}
		answer(200, map[string]any{"apiVersion": "serviceaccount.authn.krateo.io/v1alpha1", "kind": "ServiceAccountList", "items": items})
	}))
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}, &asked
}

// What the apiserver has at hand only finds the mapping; the current one
// decides, so a deletion, a change and a second mapping count at once.
func TestServiceAccountForSADecidesOnTheCurrentMapping(t *testing.T) {
	all := []string{"recent", "get", "current"}
	list := []string{"recent", "current"}
	for name, tc := range map[string]struct {
		recent, current map[string]string
		recentCode      int
		want            string
		err             error
		asked           []string
	}{
		"found": {map[string]string{"bot": "sa", "x": "other"}, map[string]string{"bot": "sa", "x": "other"}, 200,
			"bot", nil, []string{"recent", "get"}},
		"deleted since":         {map[string]string{"bot": "sa"}, nil, 200, "", ErrNoMapping, all},
		"for another SA since":  {map[string]string{"bot": "sa"}, map[string]string{"bot": "other"}, 200, "", ErrNoMapping, all},
		"renamed since":         {map[string]string{"bot": "sa"}, map[string]string{"new": "sa"}, 200, "new", nil, all},
		"created since":         {nil, map[string]string{"bot": "sa"}, 200, "bot", nil, list},
		"one of two gone since": {map[string]string{"bot": "sa", "old": "sa"}, map[string]string{"bot": "sa"}, 200, "bot", nil, list},
		"two":                   {map[string]string{"bot": "sa", "b": "sa"}, map[string]string{"bot": "sa", "b": "sa"}, 200, "", ErrAmbiguousMapping, list},
		"none":                  {nil, nil, 200, "", ErrNoMapping, list},
		"the first list fails":  {nil, map[string]string{"bot": "sa"}, 410, "bot", nil, list},
	} {
		t.Run(name, func(t *testing.T) {
			rc, asked := mappingsAPI(t, tc.recent, tc.current, tc.recentCode)
			got, err := ServiceAccountForSA(rc, "apps", "sa")
			assert.Equal(t, tc.asked, *asked)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.Name)
		})
	}
}
