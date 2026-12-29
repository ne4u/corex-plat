import { parseAsUtcDate } from './dateTime'

export interface Team { id: number; name: string; slug: string; description?: string | null }

export interface McpServer {
  id: number
  team_id: number
  name: string
  display_name: string | null
  description: string | null
  url: string | null
  enabled: boolean
  verify_tls: boolean
  auth_type: 'none' | 'bearer' | 'header' | 'oauth'
  auth_header: string | null
  has_secret: boolean
  timeout_ms: number
  max_body_bytes: number
  /** What the names of its tools start with. */
  namespace: string
  health_status: string | null
  last_error: string | null
  last_catalog_at: string | null
  transport_type: 'streamable_http' | 'stdio'
  command: string | null
  args: string[] | null
  env_var_names: string[] | null
  package_manager: string | null
  source_package_name: string | null
  installed_version: string | null
  oauth_enabled: boolean
  identity_propagation?: string
}

export interface Replica { id: number; url: string; enabled: boolean; verify_tls: boolean }

export interface CatalogEntry { name?: string; uri?: string; title?: string; description?: string }
export interface Catalog { tools: CatalogEntry[]; resources: CatalogEntry[]; prompts: CatalogEntry[] }

export interface McpIdentity {
  id: number
  team_id: number
  name: string
  description: string | null
  subject: string | null
  /** A token of coreX, one of an identity provider, or requests signed with Web Bot Auth. */
  kind: 'pat' | 'jwt' | 'wba'
  pat_prefix: string | null
  jwt_issuer: string | null
  jwt_audience: string | null
  jwt_jwks_url: string | null
  wba_signature_agent: string | null
  wba_key_thumbprints: string[]
  wba_jwks: Record<string, unknown> | null
  scopes: string[]
  max_delegation_depth: number
  enabled: boolean
  expires_at: string | null
  idp_source: string
  last_used_at: string | null
}

export interface McpPolicy {
  id: number
  team_id: number
  name: string
  enabled: boolean
  priority: number
  expression: string
  action: 'allow' | 'deny' | 'skip_dlp' | 'skip_ratelimit' | 'require_approval'
  log: boolean
  no_log: boolean
}

export type Direction = 'both' | 'request' | 'response'

export interface DlpRule {
  id: number
  team_id: number
  name: string
  enabled: boolean
  direction: Direction
  detector: string
  find_regex: string | null
  action: 'block' | 'redact' | 'tokenize'
  token_prefix: string | null
  token_ttl: number | null
  apply_to: 'json_strings' | 'all_text'
}

export interface Guardrail {
  id: number
  team_id: number
  name: string
  enabled: boolean
  direction: Direction
  pack: string
  find_regex: string | null
  action: 'block' | 'redact' | 'log'
}

export interface McpSkill {
  id: number
  team_id: number
  name: string
  description: string | null
  enabled: boolean
  enable_when: string | null
  tags: string[] | null
  published_version_id: number | null
}

export interface SkillFile { path: string; media_type: string; content_b64: string }

export interface SkillVersion {
  id: number
  version: number
  frontmatter: Record<string, unknown> | null
  body: string
  files: SkillFile[] | null
  created_by: string | null
  created_at: string
}

export interface McpEvent {
  id: number
  captured_at: string
  request_id: string | null
  session_id: string | null
  identity_id: number | null
  identity_name: string | null
  team_id: number | null
  team_name: string | null
  server_id: number | null
  server_name: string | null
  jsonrpc_method: string | null
  tool: string | null
  resource_uri: string | null
  prompt: string | null
  action: string | null
  status: string | null
  latency_ms: number | null
  error: string | null
  bytes_in: number | null
  bytes_out: number | null
  dlp_hits: unknown[] | null
  guardrail_hits: unknown[] | null
}

export interface McpMetrics {
  time: string[]
  series: { key: string; data: { time: string; count: number }[] }[]
  totals: Record<string, number>
  latency: { time: string; p50: number; p99: number; avg: number; count: number }[]
}

export interface GatewayStatus {
  configured: boolean
  reachable: boolean
  active_sessions: number
  open_circuits: { server_id: number; failures: number; open_until: number }[]
  /** What happened in the last minute, and how much of it is too much. */
  alerts: { event_type: string; recent_count: number; threshold: number }[]
  error: string | null
  config_rejected?: boolean
  config_error?: string | null
}

export interface Listener {
  id: number
  name: string
  bind_port: number
  protocol: string
  enabled: boolean
  ssl_enabled: boolean
  options: { mcp_route_enabled?: boolean } | null
}

export const serverName = (server: Pick<McpServer, 'name' | 'display_name'>) => server.display_name || server.name

export const teamName = (teams: Team[], id: number) => teams.find((team) => team.id === id)?.name ?? `#${id}`

export const isPackage = (server: McpServer) => !!server.package_manager && server.package_manager !== 'none'

/** What the backend makes of a name if no prefix is given. */
export const slugify = (name: string) => name.toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '')

export const isExpired = (identity: Pick<McpIdentity, 'expires_at'>, now = Date.now()) =>
  !!identity.expires_at && parseAsUtcDate(identity.expires_at).getTime() <= now

export const splitList = (text: string) => text.split(/[\s,]+/).filter(Boolean)

export const lines = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean)

/** The addresses at which clients reach the gateway, those with TLS first. */
export function gatewayUrls(listeners: Listener[], host: string): string[] {
  return listeners
    .filter((one) => one.enabled && (one.protocol === 'mcp' || (one.protocol !== 'tcp' && !!one.options?.mcp_route_enabled)))
    .sort((a, b) => Number(b.ssl_enabled) - Number(a.ssl_enabled))
    .map(({ ssl_enabled: tls, bind_port: port }) => `http${tls ? 's' : ''}://${host}${port === (tls ? 443 : 80) ? '' : `:${port}`}/mcp`)
}

/** Text files of a skill are kept in Base64, as the gateway serves them. */
export function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

export interface EnvRow {
  name: string
  value: string
  /** It has a value already, which is never sent to the browser. */
  saved?: boolean
}

/** For the API: a variable without a value keeps the one that is saved, and one that is left out is deleted. */
export const envOf = (rows: EnvRow[]) =>
  Object.fromEntries(rows.filter(({ name, value, saved }) => name.trim() && (value || saved)).map(({ name, value }) => [name.trim(), value]))

/** Of what a filter looks for. Translation keys cannot have the colon of the built-in patterns. */
export const checkName = (check: string) => check.replace('builtin:', '')
