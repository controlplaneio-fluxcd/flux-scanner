{{/*
Labels and annotations shared by the chart resources and the controller pod.
Resource-specific labels and annotations take precedence over common ones.
*/}}
{{- define "flux-scanner.metadata" -}}
{{- $labels := dict "app.kubernetes.io/name" "flux-scanner" "app.kubernetes.io/managed-by" .root.Release.Service }}
labels:
  {{- merge $labels (.labels | default dict) (.root.Values.commonLabels | default dict) | toYaml | nindent 2 }}
{{- with merge (dict) (.annotations | default dict) (.root.Values.commonAnnotations | default dict) }}
annotations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/*
Security context for both containers in the controller pod.
*/}}
{{- define "flux-scanner.containerSecurityContext" -}}
runAsNonRoot: true
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
capabilities:
  drop:
    - ALL
seccompProfile:
  type: RuntimeDefault
{{- end }}
