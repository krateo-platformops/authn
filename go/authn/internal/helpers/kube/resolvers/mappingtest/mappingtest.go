// Package mappingtest answers a test apiserver's reads of one ServiceAccount
// mapping by its name, from the list the test serves.
package mappingtest

import (
	"encoding/json"
	"net/http"
	"strings"
)

const byName = "/apis/serviceaccount.authn.krateo.io/v1alpha1/namespaces/krateo-system/serviceaccounts/"

// Answer answers r with the mapping it names, taken from list (the JSON of a
// ServiceAccountList), or with 404 when list has none. It reports false, and
// writes nothing, when r is not a read of one mapping.
func Answer(w http.ResponseWriter, r *http.Request, list string) bool {
	name, ok := strings.CutPrefix(r.URL.Path, byName)
	if !ok || r.Method != http.MethodGet {
		return false
	}
	var l struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal([]byte(list), &l)
	w.Header().Set("Content-Type", "application/json")
	for _, item := range l.Items {
		if meta, _ := item["metadata"].(map[string]any); meta["name"] == name {
			item["apiVersion"], item["kind"] = "serviceaccount.authn.krateo.io/v1alpha1", "ServiceAccount"
			_ = json.NewEncoder(w).Encode(item)
			return true
		}
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`))
	return true
}
