package main

import (
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

const edgeOn = "edge.clientAddress.enabled=true"

var proxyFrom = []string{
	"edge.networkPolicy.from[0].namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name=gw-ns",
	"edge.networkPolicy.from[0].podSelector.matchLabels.gateway\\.networking\\.k8s\\.io/gateway-name=gw",
}

// portAccess is what the rendered NetworkPolicies together admit per named
// container port of authn's pods: "all", the peers (as JSON), or "closed" when
// a policy selects the pods and none lists the port. With no policy at all
// every port is open ("all"). Policies on the same pods add up.
func portAccess(t *testing.T, rendered string) map[string]string {
	t.Helper()
	return portAccessOf(t, rendered, "http", "internal", "edge")
}

func portAccessOf(t *testing.T, rendered string, ports ...string) map[string]string {
	t.Helper()
	type policy struct {
		Kind string `json:"kind"`
		Spec struct {
			Ingress []struct {
				Ports []struct {
					Port string `json:"port"`
				} `json:"ports"`
				From []map[string]any `json:"from"`
			} `json:"ingress"`
		} `json:"spec"`
	}
	isolated := false
	peers := map[string][]string{}
	open := map[string]bool{}
	for _, doc := range strings.Split(rendered, "\n---\n") {
		var p policy
		require.NoError(t, yaml.Unmarshal([]byte(doc), &p))
		if p.Kind != "NetworkPolicy" {
			continue
		}
		isolated = true
		for _, r := range p.Spec.Ingress {
			for _, port := range r.Ports {
				if len(r.From) == 0 {
					open[port.Port] = true
					continue
				}
				b, _ := yaml.Marshal(r.From)
				peers[port.Port] = append(peers[port.Port], string(b))
			}
		}
	}
	out := map[string]string{}
	for _, port := range ports {
		switch {
		case !isolated, open[port]:
			out[port] = "all"
		case len(peers[port]) > 0:
			sort.Strings(peers[port])
			out[port] = strings.Join(peers[port], "|")
		default:
			out[port] = "closed"
		}
	}
	return out
}

func policyCount(rendered string) int {
	n := 0
	for _, doc := range strings.Split(rendered, "\n---\n") {
		if strings.Contains(doc, "\nkind: NetworkPolicy\n") || strings.HasPrefix(doc, "kind: NetworkPolicy\n") {
			n++
		}
	}
	return n
}

// With default values the chart gains the edge port and its Service and
// nothing else: the port is open like the public one, the header is not
// configured.
//
// okf-feature: client-address
func TestChartEdgeDefaults(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)

	svc := topLevelDoc(out, "Service", "authn-edge")
	require.NotEmpty(t, svc, "the edge Service is always rendered")
	assert.Contains(t, svc, "type: ClusterIP")
	assert.Contains(t, svc, "- port: 8092\n      targetPort: edge\n      protocol: TCP\n      name: edge",
		"a NAMED targetPort: a pod from before the upgrade has no such port, so it is no endpoint")

	assert.Contains(t, out, "- name: edge\n              containerPort: 8092")
	assert.Contains(t, out, `AUTHN_EDGE_PORT: "8092"`)
	assert.NotContains(t, out, "AUTHN_CLIENT_ADDRESS_HEADER", "switch off: authn reads no header")

	assert.Equal(t, 1, policyCount(out), "only the internal policy, as before")
	assert.Equal(t, map[string]string{"http": "all", "edge": "all", "internal": portAccess(t, out)["internal"]}, portAccess(t, out))
	assert.NotEqual(t, "all", portAccess(t, out)["internal"], "the internal port stays restricted")

	// The internal Service and the public one are as before.
	assert.NotEmpty(t, topLevelDoc(out, "Service", "authn-internal"))
	assert.Contains(t, topLevelDoc(out, "Service", "authn"), "targetPort: http")
}

// okf-feature: client-address
func TestChartEdgeSwitchOnNeedsPeers(t *testing.T) {
	out, err := renderChart(t, edgeOn)
	require.Error(t, err, "enabled without `from` must not render:\n%s", out)
	assert.Contains(t, out, "networkPolicy/from", "the schema refuses it")

	for _, empty := range []string{"edge.networkPolicy.from=null", "edge.networkPolicy.from={}"} {
		out, err = renderChart(t, edgeOn, empty)
		assert.Error(t, err, "%s:\n%s", empty, out)
	}
	// The template refuses it too, with a message that says what to do, where
	// the schema is skipped.
	out, err = renderChartWith(t, []string{"--skip-schema-validation"}, edgeOn)
	require.Error(t, err, out)
	assert.Contains(t, out, "edge.networkPolicy.from must list at least one peer")
	assert.Contains(t, out, "managedExternally")
	// Off, no peers are needed.
	out, err = renderChart(t, "edge.clientAddress.enabled=false")
	require.NoError(t, err, out)
}

// okf-feature: client-address
func TestChartEdgeSwitchOn(t *testing.T) {
	out, err := renderChart(t, append([]string{edgeOn}, proxyFrom...)...)
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_CLIENT_ADDRESS_HEADER: "X-Krateo-Client-Address"`)

	var edge string
	for _, doc := range strings.Split(out, "\n---\n") {
		if strings.Contains(doc, "name: \"authn-edge\"\n") && strings.Contains(doc, "kind: NetworkPolicy") {
			edge = doc
		}
	}
	require.NotEmpty(t, edge, "the edge policy")
	assert.Contains(t, edge, "gateway.networking.k8s.io/gateway-name: gw")
	assert.Contains(t, edge, "kubernetes.io/metadata.name: gw-ns")

	access := portAccess(t, out)
	assert.Equal(t, "all", access["http"], "the public port stays open to everyone")
	assert.Contains(t, access["edge"], "gateway-name: gw", "the edge port admits only the proxy")
	assert.Contains(t, access["edge"], "gw-ns")
	assert.NotContains(t, access["internal"], "gateway-name", "the proxy is not an internal peer")
	assert.Contains(t, access["internal"], "identity-lifecycle", "the internal port stays restricted to its own peers")
	assert.Equal(t, 2, policyCount(out))

	out, err = renderChart(t, append([]string{edgeOn, "edge.clientAddress.header=X-Real-Client"}, proxyFrom...)...)
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_CLIENT_ADDRESS_HEADER: "X-Real-Client"`)
}

// The policies together, in every combination of the internal policy and the
// edge switch: no combination opens a port that should be restricted, or closes
// the public one.
func TestChartEdgePoliciesTogether(t *testing.T) {
	t.Run("internal policy off, edge restricted: public and internal stay open, as without a policy", func(t *testing.T) {
		out, err := renderChart(t, append([]string{edgeOn, "internal.networkPolicy.enabled=false"}, proxyFrom...)...)
		require.NoError(t, err, out)
		access := portAccess(t, out)
		assert.Equal(t, "all", access["http"])
		assert.Equal(t, "all", access["internal"], "the internal policy is off: nothing restricts it, and the edge policy must not close it")
		assert.Contains(t, access["edge"], "gateway-name: gw")
		assert.Equal(t, 1, policyCount(out))
	})
	t.Run("both policies off, switch off: no policy at all", func(t *testing.T) {
		out, err := renderChart(t, "internal.networkPolicy.enabled=false")
		require.NoError(t, err, out)
		assert.Zero(t, policyCount(out))
	})
	t.Run("internal policy on, switch off: the edge port is open like the public one", func(t *testing.T) {
		out, err := renderChart(t)
		require.NoError(t, err, out)
		assert.Equal(t, "all", portAccess(t, out)["edge"])
	})
}

func TestChartEdgeManagedExternally(t *testing.T) {
	out, err := renderChart(t, edgeOn, "edge.networkPolicy.managedExternally=true")
	require.NoError(t, err, "no peers are needed when the rule is made outside:\n%s", out)
	assert.Equal(t, 1, policyCount(out), "no edge policy is rendered")
	assert.Contains(t, out, `AUTHN_CLIENT_ADDRESS_HEADER`, "authn still reads the header on the edge port")
	// The local policy opens no edge rule: the one made outside is the only one.
	assert.Equal(t, "closed", portAccess(t, out)["edge"], "nothing here admits anyone to the edge port")
	assert.Equal(t, "all", portAccess(t, out)["http"])

	// With the internal policy off too, nothing local selects the pods.
	out, err = renderChart(t, edgeOn, "edge.networkPolicy.managedExternally=true", "internal.networkPolicy.enabled=false")
	require.NoError(t, err, out)
	assert.Zero(t, policyCount(out))
}

func TestChartEdgeRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		sets []string
		want string
	}{
		{"edge port on the public port", []string{"edge.port=8082"}, "service.port"},
		{"edge port on the internal port", []string{"edge.port=8090"}, "internal.port"},
		{"X-Forwarded-For as the header", append([]string{edgeOn, "edge.clientAddress.header=X-Forwarded-For"}, proxyFrom...), ""},
		{"x-forwarded-for in lower case", append([]string{edgeOn, "edge.clientAddress.header=x-forwarded-for"}, proxyFrom...), ""},
		{"a header with a colon", append([]string{edgeOn, "edge.clientAddress.header=A:B"}, proxyFrom...), ""},
		{"an empty header", append([]string{edgeOn, "edge.clientAddress.header="}, proxyFrom...), ""},
		{"an unknown edge key", []string{"edge.surprise=1"}, ""},
		{"an unknown clientAddress key", []string{"edge.clientAddress.trustForwardedFor=true"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(t, tc.sets...)
			require.Error(t, err, "must not render:\n%s", out)
			if tc.want != "" {
				assert.Contains(t, out, tc.want)
			}
		})
	}
}

// The container port's name is a contract: other charts select authn's pods
// directly by the port named "edge", and the Service targets that name so a pod
// from before the upgrade is no endpoint. The number may change, the name may
// not.
func TestChartEdgePortNameIsAContract(t *testing.T) {
	for _, sets := range [][]string{nil, {"edge.port=9100"}} {
		out, err := renderChart(t, sets...)
		require.NoError(t, err, out)
		port := "8092"
		if len(sets) > 0 {
			port = "9100"
		}
		assert.Contains(t, out, "- name: edge\n              containerPort: "+port+"\n              protocol: TCP",
			"the container port is named edge")
		svc := topLevelDoc(out, "Service", "authn-edge")
		assert.Contains(t, svc, "- port: "+port+"\n      targetPort: edge\n", "the Service targets the name, not a number")
		assert.Contains(t, svc, "name: edge")
	}
}
