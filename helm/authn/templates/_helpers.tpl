{{/*
Expand the name of the chart.
*/}}
{{- define "authn.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "authn.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "authn.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "authn.labels" -}}
helm.sh/chart: {{ include "authn.chart" . | quote }}
{{ include "authn.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "authn.selectorLabels" -}}
app.kubernetes.io/name: {{ include "authn.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end }}

{{/*
The ServiceAccount authn runs as, and the one its RoleBinding and
ClusterRoleBindings name: the pod and its RBAC must agree, or CSR approval and
TokenReview fail with 403. With serviceAccount.create false a name is required:
the chart won't bind authn's rights (CSR approval, the kube-apiserver-client
signer, TokenReview) to the namespace's "default" ServiceAccount, which every
pod without one of its own runs as.
*/}}
{{- define "authn.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "authn.fullname" .) .Values.serviceAccount.name }}
{{- else if .Values.serviceAccount.name }}
{{- .Values.serviceAccount.name }}
{{- else }}
{{- fail "serviceAccount.name is required when serviceAccount.create is false: the chart binds authn's RBAC to it, and won't bind it to the namespace's default ServiceAccount" }}
{{- end }}
{{- end }}

{{/*
Fully-qualified image reference, honoring an optional global.imageRegistry override.
The registry host (.img.registry) is replaced by .Values.global.imageRegistry when that is set, so
a single value relocates EVERY image for a mirror / air-gapped install. Repository paths are
preserved, matching how registry replication mirrors by default. Canonical helper — identical
across all Krateo charts (shipped from the shared chart scaffold).
*/}}
{{- define "krateo.image" -}}
{{- $g := .global | default dict -}}
{{- $registry := $g.imageRegistry | default .img.registry -}}
{{- $tag := .img.tag | default .defaultTag -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry .img.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .img.repository $tag -}}
{{- end -}}
{{- end -}}

{{/*
Verification-only JWT keys of a key rotation (jwt.previousKeys), as the
JWT_PREVIOUS_KEYS value: comma-separated kid=path. Entry i is mounted under
/etc/authn/jwt-previous/<i>/. The default list applies in the template because
the installer builds values without this chart's values.yaml.
*/}}
{{- define "authn.jwtPreviousKeys" -}}
{{- $out := list -}}
{{- range $i, $k := (.Values.jwt.previousKeys | default list) -}}
{{- $key := $k.secretKey | default "private.pem" -}}
{{- $out = append $out (printf "%s=/etc/authn/jwt-previous/%d/%s" $k.kid $i $key) -}}
{{- end -}}
{{- join "," $out -}}
{{- end -}}

{{/*
The names of the Roles that hold the names of persons' credential Secrets
(credentialReaders), as a JSON list; empty without readers. How many there are is
said here only: the Roles, authn's right to write them and authn itself
(AUTHN_CREDENTIAL_READER_ROLES) all take this list.
*/}}
{{- define "authn.credentialReaderRoles" -}}
{{- $names := list -}}
{{- if .Values.credentialReaders -}}
{{- range $i := until 16 -}}
{{- $names = append $names (printf "%s-credential-readers-%d" (include "authn.fullname" $) $i) -}}
{{- end -}}
{{- end -}}
{{- $names | toJson -}}
{{- end -}}

{{/*
The value of AUTHN_CORS_ALLOWED_ORIGINS: cors.allowedOrigins joined with commas, "*" when the
list is empty. An entry that isn't written as a browser sends it would never match, so the
render refuses it, by the same rules as authn at its start (origins.go).
go/authn/testdata/allowed-origins.json holds both to one list.
*/}}
{{- define "authn.corsAllowedOrigins" -}}
{{- $origins := (.Values.cors | default dict).allowedOrigins | default (list "*") -}}
{{- range $o := $origins -}}
{{- if eq $o "*" -}}
{{- if gt (len $origins) 1 -}}
{{- fail "cors.allowedOrigins: entry \"*\" means every origin, so it has to be the only one" -}}
{{- end -}}
{{- else -}}
{{- $ok := regexMatch `^https?://([a-z0-9_-]+(\.[a-z0-9_-]+)*\.?|\[[0-9a-f:]+\])(:[1-9][0-9]{0,4})?$` $o -}}
{{- if $ok -}}
{{- $port := regexFind `:[0-9]+$` $o | trimPrefix ":" -}}
{{- $host := $o | trimSuffix (printf ":%s" $port) | trimPrefix "http://" | trimPrefix "https://" -}}
{{- if or (gt (int $port) 65535) (and (hasPrefix "https:" $o) (eq $port "443")) (and (hasPrefix "http:" $o) (eq $port "80")) -}}
{{- $ok = false -}}
{{- else if hasPrefix "[" $host -}}
{{- $ok = eq (include "authn.isBrowserIPv6" ($host | trimPrefix "[" | trimSuffix "]")) "true" -}}
{{- else if regexMatch `(^|\.)([0-9]+|0x[0-9a-f]*)\.?$` $host -}}
{{- /* a browser reads a host that ends in a number as an IPv4 address */ -}}
{{- $ok = regexMatch `^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){4}$` (printf "%s." $host) -}}
{{- end -}}
{{- end -}}
{{- if not $ok -}}
{{- fail (printf "cors.allowedOrigins: entry %q is not an origin as a browser sends it: http:// or https://, a host in lower case, a port only if it isn't 443 for https or 80 for http, and nothing after that, no / either" $o) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- join "," $origins -}}
{{- end -}}

{{/*
"true" when the string is an IPv6 address as a browser writes it: no leading zeros, and ::
for the longest run of two or more zero groups, the first of them when two are as long.
*/}}
{{- define "authn.isBrowserIPv6" -}}
{{- $group := `(0|[1-9a-f][0-9a-f]{0,3})` -}}
{{- $ok := false -}}
{{- if not (contains "::" .) -}}
{{- $ok = and (regexMatch (printf `^(%s:){7}%s$` $group $group) .) (not (regexMatch `(^|:)0:0(:|$)` .)) -}}
{{- else if regexMatch (printf `^(%s(:%s)*)?::(%s(:%s)*)?$` $group $group $group $group) . -}}
{{- $gap := sub 8 (len (regexFindAll `[0-9a-f]+` . -1)) | int -}}
{{- if and (ge $gap 2) (not (regexMatch `(^|:)0::|::0(:|$)` .)) -}}
{{- $longerBefore := regexMatch (printf `(^|:)0(:0){%d}:.*::` (sub $gap 1)) . -}}
{{- $longerAfter := regexMatch (printf `::.*(:0){%d}(:|$)` (add $gap 1)) . -}}
{{- $ok = not (or $longerBefore $longerAfter) -}}
{{- end -}}
{{- end -}}
{{- $ok -}}
{{- end -}}
