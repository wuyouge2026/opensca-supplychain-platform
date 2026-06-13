{{- /* helpers.tpl — 模板辅助函数 */ -}}
{{- define "opensca-scanner.fullname" -}}
{{- printf "%s-%s" .Release.Name "opensca" | trunc 63 | trimSuffix "-" }}
{{- end }}
