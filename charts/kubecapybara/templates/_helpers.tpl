{{- define "capybara.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "capybara.fullname" -}}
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

{{- define "capybara.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/part-of: kubecapybara
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}

{{/* The CLI finds agents with app.kubernetes.io/name=capybara-agent: keep it fixed. */}}
{{- define "capybara.agentSelector" -}}
app.kubernetes.io/name: capybara-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "capybara.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (printf "%s-agent" (include "capybara.fullname" .)) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "capybara.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}

{{- define "capybara.subjects" -}}
{{- range .groups }}
- kind: Group
  apiGroup: rbac.authorization.k8s.io
  name: {{ . | quote }}
{{- end }}
{{- range .users }}
- kind: User
  apiGroup: rbac.authorization.k8s.io
  name: {{ . | quote }}
{{- end }}
{{- range .serviceAccounts }}
- kind: ServiceAccount
  name: {{ .name | quote }}
  namespace: {{ .namespace | quote }}
{{- end }}
{{- end }}

{{/*
Service accounts of the hub and the controller. Values kept from an older
chart (helm upgrade --reuse-values) do not have them: those are the defaults.
*/}}
{{- define "capybara.createsServiceAccount" -}}
{{- if ne (get (default dict .serviceAccount) "create" | toString) "false" }}true{{ end }}
{{- end }}

{{- define "capybara.hubServiceAccountName" -}}
{{- $own := ternary (printf "%s-hub" (include "capybara.fullname" .)) "default" (eq (include "capybara.createsServiceAccount" .Values.hub) "true") }}
{{- default $own (get (default dict .Values.hub.serviceAccount) "name") }}
{{- end }}

{{- define "capybara.controllerServiceAccountName" -}}
{{- $own := ternary (printf "%s-controller" (include "capybara.fullname" .)) "default" (eq (include "capybara.createsServiceAccount" .Values.controller) "true") }}
{{- default $own (get (default dict .Values.controller.serviceAccount) "name") }}
{{- end }}

{{/* The Secret with the API token: one of the user's, or the chart's own. */}}
{{- define "capybara.tokenSecret" -}}
{{- default .Values.auth.secretName .Values.auth.existingSecret }}
{{- end }}

{{/*
The API token: auth.token, or the one the cluster has already, or a new one.
It is made once per render, for the Secret and the checksums below.
*/}}
{{- define "capybara.token" -}}
{{- if not (hasKey .Values.auth "rendered") }}
{{- $token := default "" .Values.auth.token | toString | trim }}
{{- if or .Values.auth.existingSecret (not $token) }}
{{- $token = "" }}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (include "capybara.tokenSecret" .) }}
{{- if and $existing $existing.data }}
{{- $token = get $existing.data "token" | b64dec | trim }}
{{- end }}
{{- if and (not $token) (not .Values.auth.existingSecret) }}
{{- $token = randAlphaNum 48 }}
{{- end }}
{{- end }}
{{- $_ := set .Values.auth "rendered" $token }}
{{- end }}
{{- .Values.auth.rendered }}
{{- end }}

{{/*
Annotation that restarts pods with the token, which they read at start. The
hash is too short to find a token with.
*/}}
{{- define "capybara.tokenChecksum" -}}
{{- if .Values.auth.enabled }}
checksum/token: {{ printf "%s/%s/%s" .Release.Namespace .Release.Name (include "capybara.token" .) | sha256sum | trunc 8 | quote }}
{{- end }}
{{- end }}

{{- define "capybara.tokenEnv" -}}
{{- if .Values.auth.enabled }}
- name: CAPYBARA_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "capybara.tokenSecret" . }}
      key: token
- name: CAPYBARA_REQUIRE_TOKEN # do not start with an empty one
  value: "true"
{{- end }}
{{- end }}
