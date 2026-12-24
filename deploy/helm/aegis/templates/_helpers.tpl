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
"true" when catalog.content gives a service an admin_url: only then does Aegis send AEGIS_SERVICE_KEY.
A commented-out line does not count. Nor does the bundled demo catalog (empty content): this chart
does not deploy the demo services.
*/}}
{{- define "aegis.catalogUsesServiceKey" -}}
{{- if regexMatch "(?m)^([^#\\n]*[{,.])?\\s*[\"']?admin_url[\"']?\\s*=" (.Values.catalog.content | default "") -}}
true
{{- end -}}
{{- end -}}
