{{- define "aegis.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 40 | trimSuffix "-" -}}
{{- else if contains "aegis" .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-aegis" .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "aegis.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{/* Labels every object carries. */}}
{{- define "aegis.labels" -}}
app.kubernetes.io/name: aegis
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: aegis
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* What selects one component's pods: call with (dict "ctx" . "component" "control"). */}}
{{- define "aegis.selector" -}}
app.kubernetes.io/name: aegis
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/*
"true" when the pod must wait for AEGIS_SERVICE_KEY: catalog.hasAdminUrl, or, when that is unset,
whether the catalog is your own. The bundled demo catalog does not count: this chart does not deploy
the demo services.
*/}}
{{- define "aegis.needsServiceKey" -}}
{{- $declared := .Values.catalog.hasAdminUrl -}}
{{- $own := or .Values.catalog.content (.Values.config | default dict).AEGIS_CATALOG_PATH -}}
{{- if ternary $declared $own (kindIs "bool" $declared) -}}
true
{{- end -}}
{{- end -}}

{{/* "true" only for a real yes: to a template, the text "false" is true. */}}
{{- define "aegis.fixOwnership" -}}
{{- if eq (toString .Values.persistence.fixOwnership) "true" -}}
true
{{- end -}}
{{- end -}}
