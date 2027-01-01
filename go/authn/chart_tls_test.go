package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var tlsOn = []string{"tls.issuerRef.kind=ClusterIssuer", "tls.issuerRef.name=krateo-platform-ca"}

// tls is an option: unset it renders nothing. Set, it adds a port to the public
// and to the edge Service, both NAMED, with one certificate for both; the plain
// ports and the internal listener stay as they are.
//
// okf-feature: tls
func TestChartPublicTLS(t *testing.T) {
	off, err := renderChart(t)
	require.NoError(t, err, off)
	for _, s := range []string{"AUTHN_TLS_", "AUTHN_EDGE_TLS_", "edge-https", "name: https", "kind: Certificate", "authn-tls"} {
		assert.NotContains(t, off, s)
	}

	on, err := renderChart(t, tlsOn...)
	require.NoError(t, err, on)
	pub, edge := topLevelDoc(on, "Service", "authn"), topLevelDoc(on, "Service", "authn-edge")
	assert.Contains(t, pub, "- port: 8443\n      targetPort: https\n      protocol: TCP\n      name: https")
	assert.Contains(t, pub, "- port: 8082\n      targetPort: http\n", "the plain port stays")
	assert.Contains(t, edge, "- port: 8444\n      targetPort: edge-https\n      protocol: TCP\n      name: edge-https")
	assert.Contains(t, edge, "- port: 8092\n      targetPort: edge\n", "the plain port stays")
	assert.Equal(t, topLevelDoc(off, "Service", "authn-internal"), topLevelDoc(on, "Service", "authn-internal"))

	cert := topLevelDoc(on, "Certificate", "authn-tls")
	require.NotEmpty(t, cert)
	for _, svc := range []string{"authn", "authn-edge"} {
		assert.Contains(t, cert, "    - \""+svc+"\"\n")
		assert.Regexp(t, `(?m)^    - "`+svc+`\.[a-z0-9-]+\.svc"$`, cert)
		assert.Regexp(t, `(?m)^    - "`+svc+`\.[a-z0-9-]+\.svc\.cluster\.local"$`, cert)
	}
	assert.NotContains(t, cert, "internal", "the internal listener has a certificate of its own")

	dep := topLevelDoc(on, "Deployment", "authn")
	assert.Contains(t, dep, "- name: https\n              containerPort: 8443")
	assert.Contains(t, dep, "- name: edge-https\n              containerPort: 8444")
	assert.Contains(t, dep, "mountPath: /etc/authn/tls\n")
	assert.Contains(t, dep, "secretName: \"authn-tls\"\n")
	cm := topLevelDoc(on, "ConfigMap", "authn")
	assert.Contains(t, cm, `AUTHN_TLS_PORT: "8443"`)
	assert.Contains(t, cm, `AUTHN_EDGE_TLS_PORT: "8444"`)
	assert.Contains(t, cm, "AUTHN_TLS_CERT_FILE: /etc/authn/tls/tls.crt")
	assert.Contains(t, cm, "AUTHN_TLS_KEY_FILE: /etc/authn/tls/tls.key")
}

// Each encrypted port is as open as its plain twin, whichever policies render.
func TestChartPublicTLSNetworkPolicy(t *testing.T) {
	edge := append([]string{edgeOn}, proxyFrom...)
	for name, sets := range map[string][]string{
		"defaults":                           nil,
		"client address":                     edge,
		"client address, no internal policy": append([]string{"internal.networkPolicy.enabled=false"}, edge...),
		"no policy":                          {"internal.networkPolicy.enabled=false"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := renderChart(t, append(append([]string{}, tlsOn...), sets...)...)
			require.NoError(t, err, out)
			got := portAccessOf(t, out, "http", "https", "edge", "edge-https")
			assert.Equal(t, "all", got["https"])
			assert.Equal(t, got["http"], got["https"])
			assert.Equal(t, got["edge"], got["edge-https"])
			if name == "client address" {
				assert.NotContains(t, []string{"all", "closed"}, got["edge-https"], "control: the proxy alone")
			}
		})
	}
}

// okf-feature: tls
func TestChartPublicTLSRefusals(t *testing.T) {
	for _, tc := range []struct{ set, want string }{
		{"tls.port=8082", "tls.port (8082) must differ"},
		{"tls.port=8090", "tls.port (8090) must differ"},
		{"tls.edgePort=8443", "tls.edgePort (8443) must differ"},
		{"tls.edgePort=8092", "tls.edgePort (8092) must differ"},
	} {
		out, err := renderChart(t, append(append([]string{}, tlsOn...), tc.set)...)
		require.Error(t, err, tc.set)
		assert.Contains(t, out, tc.want)
	}
	out, err := renderChart(t, "tls.issuerRef.name=krateo-platform-ca")
	require.Error(t, err)
	assert.Contains(t, out, "tls.issuerRef.kind must be Issuer or ClusterIssuer")
	_, err = renderChart(t, "tls.issuerRef.kind=Certificate", "tls.issuerRef.name=x")
	assert.Error(t, err)
}
