{{- define "rbac-v3.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-rbac-v3" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "rbac-v3.labels" -}}
app.kubernetes.io/part-of: sentinel-rbac-v3
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "rbac-v3.postgresSecretName" -}}
{{- if and (not .Values.postgresql.enabled) .Values.externalPostgresql.existingSecret -}}
{{- .Values.externalPostgresql.existingSecret -}}
{{- else -}}
{{- printf "%s-generated-conn" (include "rbac-v3.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "rbac-v3.postgresRwSecretKey" -}}
{{- if and (not .Values.postgresql.enabled) .Values.externalPostgresql.existingSecret -}}
{{- .Values.externalPostgresql.readWriteConnectionKey -}}
{{- else -}}
connection-string-rw
{{- end -}}
{{- end -}}

{{- define "rbac-v3.postgresRoSecretKey" -}}
{{- if and (not .Values.postgresql.enabled) .Values.externalPostgresql.existingSecret -}}
{{- .Values.externalPostgresql.readOnlyConnectionKey -}}
{{- else -}}
connection-string-ro
{{- end -}}
{{- end -}}

{{- define "rbac-v3.redisSecretName" -}}
{{- if and (not .Values.redis.enabled) .Values.externalRedis.existingSecret -}}
{{- .Values.externalRedis.existingSecret -}}
{{- else -}}
{{- printf "%s-generated-conn" (include "rbac-v3.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "rbac-v3.redisSecretKey" -}}
{{- if and (not .Values.redis.enabled) .Values.externalRedis.existingSecret -}}
{{- .Values.externalRedis.connectionStringKey -}}
{{- else -}}
redis-connection
{{- end -}}
{{- end -}}

{{- define "rbac-v3.kafkaBootstrapServers" -}}
{{- if .Values.kafka.enabled -}}
{{- printf "%s-kafka:9092" .Release.Name -}}
{{- else if .Values.externalKafka.enabled -}}
{{- .Values.externalKafka.bootstrapServers -}}
{{- end -}}
{{- end -}}
