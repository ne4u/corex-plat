{{/*
Common labels
*/}}
{{- define "corex-manager.labels" -}}
app.kubernetes.io/name: corex-manager
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: corex-manager
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{/*
Selector labels for the corex sidecar Pod
*/}}
{{- define "corex-manager.podSelectorLabels" -}}
app.kubernetes.io/name: corex-manager
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: corex-pod
{{- end }}

{{/*
Full image reference helper
*/}}
{{- define "corex-manager.image" -}}
{{ .repository }}:{{ .tag | default "latest" }}
{{- end }}

{{/*
Namespace helper
*/}}
{{- define "corex-manager.namespace" -}}
{{ .Values.namespaceOverride | default .Release.Namespace }}
{{- end }}

{{/*
What follows the name of a service in its full DNS name
*/}}
{{- define "corex-manager.serviceDomain" -}}
{{ include "corex-manager.namespace" . }}.svc.{{ .Values.clusterDomain }}
{{- end }}

{{/*
ServiceAccount of the sidecar Pod
*/}}
{{- define "corex-manager.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{ .Values.serviceAccount.name | default (printf "%s-corex" .Release.Name) }}
{{- else -}}
{{ .Values.serviceAccount.name | default "default" }}
{{- end -}}
{{- end }}

{{/*
Port of the remote-node receiver in the angie container
*/}}
{{- define "corex-manager.receiverPort" -}}
{{- if .Values.ha.enabled }}{{ .Values.ha.peerPort }}{{ else }}9100{{ end -}}
{{- end }}

{{/*
All Angie pods, as HAPROXY_INSTANCES has them: name=url;name=url
*/}}
{{- define "corex-manager.instances" -}}
{{- $pods := list -}}
{{- range $i := until (int .Values.corexPod.replicas) -}}
{{- $pod := printf "%s-corex-%d" $.Release.Name $i -}}
{{- $pods = append $pods (printf "%s=http://%s.%s-corex-headless.%s:%v" $pod $pod $.Release.Name (include "corex-manager.serviceDomain" $) $.Values.ha.peerPort) -}}
{{- end -}}
{{ join ";" $pods }}
{{- end }}

{{/*
PostgreSQL connection string
*/}}
{{- define "corex-manager.databaseUrl" -}}
{{- if .Values.postgres.enabled -}}
postgresql+psycopg2://{{ .Values.postgres.user | urlquery | replace "+" "%20" }}:{{ .Values.postgres.password | urlquery | replace "+" "%20" }}@postgres:5432/{{ .Values.postgres.database }}
{{- else -}}
postgresql+psycopg2://{{ .Values.postgres.external.user | urlquery | replace "+" "%20" }}:{{ .Values.postgres.external.password | urlquery | replace "+" "%20" }}@{{ .Values.postgres.external.host }}:{{ .Values.postgres.external.port | default 5432 }}/{{ .Values.postgres.external.database }}
{{- end -}}
{{- end }}

{{/*
Valkey URL
*/}}
{{- define "corex-manager.valkeyUrl" -}}
{{- if .Values.valkey.enabled -}}
{{- $host := "valkey" -}}
{{- if and .Values.ha.enabled (gt (int (.Values.valkey.replicas | default 1)) 1) -}}
{{- $host = printf "valkey-0.valkey-headless.%s" (include "corex-manager.serviceDomain" .) -}}
{{- end -}}
{{- if .Values.valkey.password -}}
valkey://:{{ .Values.valkey.password | urlquery | replace "+" "%20" }}@{{ $host }}:6379/0
{{- else -}}
valkey://{{ $host }}:6379/0
{{- end -}}
{{- else -}}
{{- if .Values.valkey.external.password -}}
valkey://:{{ .Values.valkey.external.password | urlquery | replace "+" "%20" }}@{{ .Values.valkey.external.host }}:{{ .Values.valkey.external.port | default 6379 }}/0
{{- else -}}
valkey://{{ .Values.valkey.external.host }}:{{ .Values.valkey.external.port | default 6379 }}/0
{{- end -}}
{{- end -}}
{{- end }}
