{{- define "carrack.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "carrack.fullname" -}}
{{- if contains .Chart.Name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "carrack.selectorLabels" -}}
app.kubernetes.io/name: {{ include "carrack.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "carrack.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "carrack.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "carrack.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- .Values.serviceAccount.name | default (include "carrack.fullname" .) }}
{{- else }}
{{- .Values.serviceAccount.name | default "default" }}
{{- end }}
{{- end }}

{{- define "carrack.publicUrl" -}}
{{- if .Values.publicUrl }}
{{- .Values.publicUrl }}
{{- else if and .Values.ingress.enabled .Values.ingress.hosts }}
{{- $host := first .Values.ingress.hosts }}
{{- $tls := false }}
{{- range .Values.ingress.tls }}{{ if has $host .hosts }}{{ $tls = true }}{{ end }}{{ end }}
{{- printf "%s://%s" (ternary "https" "http" $tls) $host }}
{{- else }}
{{- printf "http://%s:%v" (include "carrack.fullname" .) .Values.service.port }}
{{- end }}
{{- end }}

{{/* Refuse configurations that would lose data or fork the metadata. */}}
{{- define "carrack.validate" -}}
{{- $backend := .Values.metadata.backend }}
{{- if not (has $backend (list "embedded" "bucketLog" "tursoCloud" "postgres")) }}
{{- fail (printf "metadata.backend must be embedded, bucketLog, tursoCloud, or postgres, not %q" $backend) }}
{{- end }}
{{- if and (ne $backend "postgres") (gt (int .Values.replicaCount) 1) }}
{{- fail (printf "metadata.backend %s allows one replica; use postgres for more" $backend) }}
{{- end }}
{{- if and (ne $backend "embedded") (not .Values.storage.url) }}
{{- fail (printf "metadata.backend %s keeps no volume, so blobs need a bucket: set storage.url" $backend) }}
{{- end }}
{{- if and (has $backend (list "postgres" "tursoCloud")) (not .Values.secret.name) }}
{{- fail (printf "metadata.backend %s reads its credentials from secret.name" $backend) }}
{{- end }}
{{- if and (eq $backend "postgres") (not .Values.metadata.databaseUrl) (not .Values.secret.keys.databaseUrl) }}
{{- fail "metadata.backend postgres needs metadata.databaseUrl or secret.keys.databaseUrl" }}
{{- end }}
{{- if and .Values.storage.redirects (not .Values.storage.url) }}
{{- fail "storage.redirects needs storage.url: local storage cannot presign download URLs" }}
{{- end }}
{{- if and (eq $backend "tursoCloud") (not .Values.metadata.tursoDatabaseUrl) }}
{{- fail "metadata.backend tursoCloud needs metadata.tursoDatabaseUrl" }}
{{- end }}
{{- end }}

{{- define "carrack.dashboard.fullname" -}}
{{- printf "%s-dashboard" (include "carrack.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "carrack.dashboard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "carrack.name" . }}-dashboard
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Whether the dashboard shares the registry's ingress hosts, taking / there. */}}
{{- define "carrack.dashboard.sharesHost" -}}
{{- if and .Values.dashboard.enabled .Values.ingress.enabled (not .Values.dashboard.ingress.host) }}true{{ end }}
{{- end }}

{{- define "carrack.dashboard.publicUrl" -}}
{{- $d := .Values.dashboard }}
{{- if $d.publicUrl }}
{{- $d.publicUrl }}
{{- else if and .Values.ingress.enabled $d.ingress.host }}
{{- $tls := false }}
{{- range $d.ingress.tls }}{{ if has $d.ingress.host .hosts }}{{ $tls = true }}{{ end }}{{ end }}
{{- printf "%s://%s" (ternary "https" "http" $tls) $d.ingress.host }}
{{- else if include "carrack.dashboard.sharesHost" . }}
{{- include "carrack.publicUrl" . }}
{{- else }}
{{- fail "dashboard.enabled needs dashboard.publicUrl (the URL browsers open), or ingress.enabled to derive it" }}
{{- end }}
{{- end }}

{{/* The Secret's keys Carrack reads, as files under /run/secrets/carrack, each with the _FILE variable naming it. */}}
{{- define "carrack.secretFiles" -}}
{{- $secret := .Values.secret }}
{{- $backend := .Values.metadata.backend }}
{{- $files := list }}
{{- if $secret.name }}
{{- with $secret.keys.encryptionKey }}{{ $files = append $files (dict "env" "CARRACK_ENCRYPTION_KEY_FILE" "key" .) }}{{ end }}
{{- with $secret.keys.bootstrapToken }}{{ $files = append $files (dict "env" "CARRACK_BOOTSTRAP_TOKEN_FILE" "key" .) }}{{ end }}
{{- if eq $backend "postgres" }}
{{- if $.Values.metadata.databaseUrl }}
{{- with $secret.keys.databasePassword }}{{ $files = append $files (dict "env" "CARRACK_DATABASE_PASSWORD_FILE" "key" .) }}{{ end }}
{{- else }}
{{- $files = append $files (dict "env" "CARRACK_DATABASE_URL_FILE" "key" $secret.keys.databaseUrl) }}
{{- end }}
{{- end }}
{{- if eq $backend "tursoCloud" }}
{{- $files = append $files (dict "env" "CARRACK_TURSO_AUTH_TOKEN_FILE" "key" $secret.keys.tursoAuthToken) }}
{{- end }}
{{- end }}
{{- toYaml $files }}
{{- end }}
