import type { TFunction } from 'i18next'

/** What the forwarding of logs is called in Vector: a source, and a sink for it. */
export const LOG_SOURCES = ['corex', 'waf', 'mcp'] as const
export type LogSource = (typeof LOG_SOURCES)[number]

export type Options = Record<string, unknown>
export interface Destination { id: number; name: string; type: string; source: string; options: Options; enabled: boolean }
export type DestinationData = Omit<Destination, 'id'>

/** Stands for a stored secret. The API never says what it is, and keeps it if it gets this back. */
export const SECRET_MASK = '********'

export const has = (options: Options, key: string) => String(options[key] ?? '').trim() !== ''
const signsIn = (...ways: string[]) => (options: Options) => ways.includes(String(options.auth_strategy ?? 'none'))
const withSecret = (options: Options) => (options.azure_credential_kind || 'client_secret') === 'client_secret'
const withKey = (options: Options) => has(options, 'access_key_id') || has(options, 'secret_access_key')

export interface OptionField {
  key: string
  /** "url" is one address, "urls" are several, "check" is on unless it says otherwise, "headers" is a line for each. */
  kind?: 'text' | 'url' | 'urls' | 'select' | 'check' | 'headers' | 'secret'
  /** The first one is what Vector uses without a choice. They are names of their own, or have a text (`words`). */
  choices?: string[]
  words?: boolean
  /** Text of the label, if it is not that of the key. */
  label?: string
  hint?: string
  placeholder?: string | Record<LogSource, string>
  /** Vector refuses its whole configuration, and forwards nothing at all, if one of these is missing. */
  required?: boolean | ((options: Options) => boolean)
  /** Fields that mean nothing with the other choices are neither shown nor sent. */
  when?: (options: Options) => boolean
  /** An older "index_waf" counts more than "index". */
  perSource?: boolean
  /** Not needed by most. */
  more?: boolean
}

const COMPRESSION = (...choices: string[]): OptionField => ({ key: 'compression', kind: 'select', choices, more: true })
const CERTIFICATE: OptionField = { key: 'tls_verify_certificate', kind: 'check', hint: 'tls_verify_certificate', more: true }
const BASIC: OptionField[] = [
  { key: 'user', required: true, when: signsIn('basic') },
  { key: 'password', kind: 'secret', required: true, when: signsIn('basic') },
]
const BEARER: OptionField[] = [
  { key: 'auth_strategy', kind: 'select', choices: ['none', 'basic', 'bearer'], words: true },
  ...BASIC,
  { key: 'token', kind: 'secret', required: true, when: signsIn('bearer') },
]

/** The keys are those that `_render_sink_block` in backend/app/services/vector_pipeline.py reads. */
export const DESTINATIONS: Record<string, { name: string; fields: OptionField[] }> = {
  aws_s3: {
    name: 'Amazon S3',
    fields: [
      { key: 'bucket', required: true },
      { key: 'region', required: true, placeholder: 'eu-central-1' },
      { key: 'key_prefix', perSource: true, placeholder: { corex: 'corex/corex/%Y/%m/%d/', waf: 'corex/waf/%Y/%m/%d/', mcp: 'corex/mcp/%Y/%m/%d/' } },
      { key: 'access_key_id', kind: 'secret', hint: 'access_key_id', required: withKey },
      { key: 'secret_access_key', kind: 'secret', required: withKey },
      { key: 'session_token', kind: 'secret', when: withKey, more: true },
      { key: 'assume_role', when: withKey, placeholder: 'arn:aws:iam::123456789012:role/logs', more: true },
      { key: 'endpoint', kind: 'url', label: 's3_endpoint', hint: 's3_endpoint', placeholder: 'https://minio.example.com', more: true },
      COMPRESSION('gzip', 'zstd', 'none'),
    ],
  },
  azure_logs_ingestion: {
    name: 'Azure Monitor',
    fields: [
      { key: 'endpoint', kind: 'url', required: true, placeholder: 'https://my-endpoint.ingest.monitor.azure.com' },
      { key: 'dcr_immutable_id', required: true, placeholder: 'dcr-…' },
      { key: 'stream_name', required: true, perSource: true, placeholder: 'Custom-corex' },
      { key: 'azure_credential_kind', kind: 'select', choices: ['client_secret', 'managed_identity'], words: true, label: 'auth_strategy' },
      { key: 'tenant_id', required: true, when: withSecret },
      { key: 'client_id', required: true, when: withSecret },
      { key: 'client_secret', kind: 'secret', required: true, when: withSecret },
    ],
  },
  datadog_logs: {
    name: 'Datadog',
    fields: [
      { key: 'api_key', kind: 'secret', required: true },
      { key: 'site', kind: 'select', choices: ['datadoghq.com', 'datadoghq.eu', 'us3.datadoghq.com', 'us5.datadoghq.com', 'ap1.datadoghq.com'] },
      { key: 'endpoint', kind: 'url', placeholder: 'https://http-intake.logs.datadoghq.com', more: true },
      COMPRESSION('zstd', 'gzip', 'none'),
    ],
  },
  elasticsearch: {
    name: 'Elasticsearch / OpenSearch',
    fields: [
      { key: 'endpoints', kind: 'urls', hint: 'endpoints', required: true, placeholder: 'https://es1.example.com:9200' },
      { key: 'index', perSource: true, placeholder: { corex: 'corex-log-%Y.%m.%d', waf: 'waf-logs-%Y.%m.%d', mcp: 'mcp-events-%Y.%m.%d' } },
      { key: 'auth_strategy', kind: 'select', choices: ['none', 'basic', 'api_key'], words: true },
      ...BASIC,
      { key: 'api_key', kind: 'secret', hint: 'elastic_key', required: true, when: signsIn('api_key') },
      { key: 'opensearch_service_type', kind: 'select', choices: ['', 'managed', 'serverless'], words: true, more: true },
      CERTIFICATE,
      { key: 'tls_verify_hostname', kind: 'check', more: true },
    ],
  },
  http: {
    name: 'HTTP',
    fields: [
      { key: 'uri', kind: 'url', label: 'endpoint', required: true, placeholder: 'https://logs.example.com/ingest' },
      ...BEARER,
      { key: 'method', kind: 'select', choices: ['post', 'put', 'patch'], more: true },
      { key: 'encoding', kind: 'select', choices: ['ndjson', 'json', 'text'], words: true, more: true },
      { key: 'compression', kind: 'select', choices: ['none', 'gzip'], more: true },
      { key: 'headers', kind: 'headers', hint: 'headers', placeholder: 'X-Environment: production', more: true },
      CERTIFICATE,
    ],
  },
  new_relic: {
    name: 'New Relic',
    fields: [
      { key: 'account_id', required: true },
      { key: 'license_key', kind: 'secret', required: true },
      { key: 'region', kind: 'select', choices: ['us', 'eu'] },
      COMPRESSION('gzip', 'none'),
    ],
  },
  splunk_hec_logs: {
    name: 'Splunk',
    fields: [
      { key: 'endpoint', kind: 'url', hint: 'splunk_endpoint', required: true, placeholder: 'https://splunk.example.com:8088' },
      { key: 'token', kind: 'secret', required: true },
      { key: 'index' },
      { key: 'sourcetype', placeholder: '_json', more: true },
      { key: 'source', label: 'splunk_source', more: true },
      { key: 'host_key', placeholder: 'hostname', more: true },
      { key: 'endpoint_target', kind: 'select', choices: ['event', 'raw'], more: true },
      CERTIFICATE,
    ],
  },
  victorialogs: {
    name: 'VictoriaLogs',
    fields: [
      { key: 'endpoint', kind: 'url', required: true, placeholder: 'http://victorialogs:9428' },
      ...BEARER,
      { key: 'account_id', placeholder: '0', more: true },
      { key: 'project_id', placeholder: '0', more: true },
      { key: 'stream_fields', hint: 'stream_fields', placeholder: 'corex_source,listener', more: true },
      COMPRESSION('gzip', 'zstd', 'none'),
      CERTIFICATE,
    ],
  },
}

export const destinationName = (type: string) => DESTINATIONS[type]?.name ?? type
export const fieldsFor = (type: string, options: Options) => (DESTINATIONS[type]?.fields ?? []).filter(({ when }) => !when || when(options))
export const isRequired = ({ required }: OptionField, options: Options) => (typeof required === 'function' ? required(options) : !!required)
/** As `_opt_bool` in the backend, but what is not set is on, as in Vector. */
export const isOn = (value: unknown) => value === undefined || value === null || value === '' || ['true', '1', 'yes'].includes(String(value).toLowerCase())

const asText = (value: unknown) => (Array.isArray(value) ? value.join(', ') : String(value ?? ''))
const asList = (value: unknown) => asText(value).split(',').map((one) => one.trim()).filter(Boolean)
const headerLines = (value: unknown) =>
  value && typeof value === 'object' ? Object.entries(value).map(([name, content]) => `${name}: ${content}`).join('\n') : asText(value)

/** The stored options as the form edits them: texts, but for the checks. */
export function startOptions({ type, source, options }: Pick<Destination, 'type' | 'source' | 'options'>): Options {
  const out = { ...options }
  for (const { key, kind, perSource } of DESTINATIONS[type]?.fields ?? []) {
    const own = `${key}_${source}`
    if (perSource && has(out, own)) out[key] = out[own]
    if (perSource) delete out[own]
    if (kind === 'headers') out[key] = headerLines(out[key])
    else if (kind !== 'check' && key in out) out[key] = asText(out[key])
  }
  return out
}

/** Settings from elsewhere, such as Terraform, that the form has no field for. */
export const otherOptions = (type: string, options: Options) =>
  Object.keys(options).filter((key) => has(options, key) && !DESTINATIONS[type]?.fields.some((field) => field.key === key))

/** The options to save. Settings that the form does not know stay as they are. */
export function savedOptions(type: string, options: Options): Options {
  const out: Options = Object.fromEntries(otherOptions(type, options).map((key) => [key, options[key]]))
  for (const { key, kind } of fieldsFor(type, options)) {
    if (kind === 'check') {
      // Vector checks certificates unless told otherwise.
      if (has(options, key)) out[key] = isOn(options[key])
    } else if (!has(options, key)) continue
    else if (kind === 'urls') out[key] = asList(options[key])
    else if (kind === 'headers') {
      out[key] = Object.fromEntries(String(options[key]).split('\n').filter((line) => line.trim()).map((line) => {
        const at = line.indexOf(':')
        return [line.slice(0, at).trim(), line.slice(at + 1).trim()]
      }))
    } else out[key] = String(options[key]).trim()
  }
  return out
}

export type DestinationProblem = { kind: 'missing' | 'noUrl' | 'badHeader'; field: OptionField }

/** Why Vector would refuse the options. One that is off can be incomplete, as nothing uses it yet. */
export function problemOf(type: string, options: Options, enabled: boolean): DestinationProblem | null {
  for (const field of fieldsFor(type, options)) {
    const { key, kind } = field
    if (!has(options, key)) {
      if (enabled && isRequired(field, options)) return { kind: 'missing', field }
      continue
    }
    // Vector puts in environment variables, as in "${LOGS_URL}".
    if ((kind === 'url' || kind === 'urls') && !asList(options[key]).every((one) => /^(https?:\/\/.|\$)/i.test(one))) return { kind: 'noUrl', field }
    if (kind === 'headers' && !String(options[key]).split('\n').every((line) => !line.trim() || /^\s*[^\s:]+\s*:/.test(line))) return { kind: 'badHeader', field }
  }
  return null
}

/** The problem in words. */
export const problemWords = (t: TFunction, { kind, field }: DestinationProblem) =>
  t(`pages:logs.forwarding.problems.${kind}`, { field: t(`pages:logs.options.${field.label ?? field.key}`) })

/** Names become names in the configuration of Vector, where these characters are all the same. */
const component = ({ name, source }: { name: string; source: string }) => `${name.trim().replace(/[^A-Za-z0-9_]/g, '_')}_${source}`
export const nameTaken = (wanted: { name: string; source: string }, others: { name: string; source: string }[]) =>
  others.some((one) => one.name === wanted.name.trim() || component(one) === component(wanted))

/** The part of the options that says where the logs go. */
export function placeOf({ type, options }: Pick<Destination, 'type' | 'options'>): string {
  if (type === 'datadog_logs') return asText(options.endpoint || options.site || 'datadoghq.com')
  return asText(options.endpoints || options.uri || options.bucket || options.endpoint || options.account_id)
}
