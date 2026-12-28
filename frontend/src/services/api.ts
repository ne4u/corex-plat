import axios from 'axios'
import { clearAiChatStorage } from './aiChatStorage'
import type { SecurityRisks } from '../lib/securityRisks'

const api = axios.create({
  baseURL: '/api/v1',
  headers: {
    'Content-Type': 'application/json',
  },
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    // Password expired — backend blocks all non-auth endpoints with 403.
    // Notify the app to show the forced password-change modal instead of
    // redirecting to login.
    if (
      err.response?.status === 403 &&
      err.response?.data?.detail === 'password_change_required'
    ) {
      window.dispatchEvent(new CustomEvent('password-change-required'))
      return Promise.reject(err)
    }
    // An answer to the token before the last refresh says nothing about the current session.
    const token = localStorage.getItem('token')
    const current = !token || err.config?.headers?.Authorization === `Bearer ${token}`
    if (err.response?.status === 401 && current && !err.config?.url?.startsWith('/auth/')) {
      localStorage.removeItem('token')
      clearAiChatStorage()
      window.location.href = '/login'
    }
    return Promise.reject(err)
  },
)

export default api

export const login = (username: string, password: string, totpCode?: string) =>
  api.post(
    '/auth/token',
    `username=${encodeURIComponent(username)}&password=${encodeURIComponent(password)}` +
      (totpCode ? `&totp_code=${encodeURIComponent(totpCode)}` : ''),
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
  )

export const logout = () => api.post('/auth/logout')

export const auth = {
  refresh: () => api.post('/auth/refresh'),
  session: () => api.get('/auth/session'),
  me: () => api.get('/auth/me'),
  getPreferences: () => api.get('/auth/preferences'),
  updatePreferences: (data: Record<string, unknown>) => api.put('/auth/preferences', data),
  changePassword: (currentPassword: string, newPassword: string) =>
    api.post('/auth/change-password', { current_password: currentPassword, new_password: newPassword }),
}

export const totp = {
  setup: (alias?: string) => api.post('/auth/totp/setup', { alias }),
  verify: (code: string) => api.post('/auth/totp/verify', { code }),
  disable: (password: string) => api.post('/auth/totp/disable', { password }),
}

export const applyConfig = (comment?: string) => api.post('/config/apply', { comment })
export const revertConfig = () => api.post('/config/revert', { confirm: true })
export const getTask = (id: number) => api.get(`/tasks/${id}`)
export const previewConfig = () => api.get('/config/preview')
export const previewAllConfigs = () => api.get('/config/preview-all')
export const getConfigStatus = () => api.get('/config/status')
export const getConfigDiff = () => api.get('/config/diff')
export const getSystemHealth = () => api.get('/system/health')
export const restartService = (service: string) => api.post(`/system/services/${service}/restart`)

export const snapshots = {
  list: () => api.get('/config/snapshots'),
  rollback: (id: number) => api.post(`/config/snapshots/${id}/rollback`),
}
export const getStats = () => api.get('/stats')
/** Structured live Angie status (peers, zones, shared memory, caches, alerts). */
export const getLiveStats = () => api.get('/stats/live')

export const getSecurityRisks = () => api.get<SecurityRisks>('/security/risks')

export const metrics = {
  get: (from?: string, to?: string, step?: number) =>
    api.get('/haproxy-stats', { params: { from, to, step } }),
}

export const wafMetrics = {
  get: (from?: string, to?: string, step?: number, breakdown?: string) =>
    api.get('/waf/haproxy-stats', { params: { from, to, step, breakdown } }),
  summary: (from?: string, to?: string) => api.get('/waf/summary', { params: { from, to } }),
}

export const getErrorDetail = (err: unknown, fallback = 'Request failed'): string => {
  if (axios.isAxiosError<{ detail?: unknown }>(err) && err.response?.data?.detail) {
    const detail = err.response.data.detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail)) {
      return detail.map((item) => {
        if (typeof item === 'string') return item
        if (item && typeof item === 'object' && 'msg' in item) return String((item as { msg: unknown }).msg).replace(/^Value error,\s*/, '')
        return JSON.stringify(item)
      }).join('; ')
    }
    return JSON.stringify(detail)
  }
  if (err instanceof Error) return err.message
  return fallback
}

export interface CertificateFiles {
  fullchain: string
  key?: string
}

export const certificates = {
  list: (kind?: string) => api.get('/certificates', { params: kind ? { kind } : undefined }),
  create: (data: Record<string, unknown>) => api.post('/certificates', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/certificates/${id}`, data),
  issue: (id: number) => api.post(`/certificates/${id}/issue`),
  upload: (id: number, data: CertificateFiles) => api.postForm(`/certificates/${id}/upload`, data),
  /** What a certificate is and whether the key belongs to it. Stores nothing. */
  inspect: (data: CertificateFiles) => api.postForm('/certificates/inspect', data),
  renew: () => api.post('/certificates/renew'),
  remove: (id: number) => api.delete(`/certificates/${id}`),
  dnsProviders: () => api.get('/certificates/dns-providers'),
  acmeCas: () => api.get('/certificates/acme-cas'),
  issueStatus: () => api.get('/certificates/issue-status'),
  cancelIssue: (taskId: number) => api.post(`/tasks/${taskId}/cancel`),
}

export const dns = {
  publicIp: () => api.get('/dns/public-ip'),
  lookup: (query: { names: string[]; types: string[]; servers: string[]; dnssec: boolean; recurse: boolean; tcp: boolean; nsid: boolean }) => {
    const params = new URLSearchParams()
    query.names.forEach((name) => params.append('name', name))
    query.types.forEach((type) => params.append('type', type))
    query.servers.forEach((server) => params.append('server', server))
    for (const option of ['dnssec', 'recurse', 'tcp', 'nsid'] as const) params.append(option, String(query[option]))
    params.append('raw', 'true')
    return api.get('/dns/lookup', { params })
  },
  trace: (name: string, type: string) => api.get('/dns/trace', { params: { name, type } }),
  listAccounts: (provider?: string) => api.get('/dns/accounts', { params: provider ? { provider } : undefined }),
  getAccount: (id: number) => api.get(`/dns/accounts/${id}`),
  createAccount: (data: Record<string, unknown>) => api.post('/dns/accounts', data),
  updateAccount: (id: number, data: Record<string, unknown>) => api.put(`/dns/accounts/${id}`, data),
  deleteAccount: (id: number) => api.delete(`/dns/accounts/${id}`),
  testAccount: (id: number) => api.post(`/dns/accounts/${id}/test`),
  listZones: (id: number) => api.get(`/dns/accounts/${id}/zones`),
  createZone: (id: number, name: string) => api.post(`/dns/accounts/${id}/zones`, { name }),
  getNameservers: (id: number, zone: string) => api.get(`/dns/accounts/${id}/zones/${encodeURIComponent(zone)}/nameservers`),
  // The account at the registrar, which can be another one than the account of the zone.
  updateNameservers: (registrarId: number, domain: string, nameservers: string[]) =>
    api.put(`/dns/accounts/${registrarId}/domains/${encodeURIComponent(domain)}/nameservers`, { nameservers }, { params: { confirm: true } }),
  listRecords: (id: number, zone: string) => api.get(`/dns/accounts/${id}/zones/${encodeURIComponent(zone)}/records`),
  createRecord: (id: number, zone: string, data: Record<string, unknown>) =>
    api.post(`/dns/accounts/${id}/zones/${encodeURIComponent(zone)}/records`, data),
  updateRecord: (id: number, zone: string, recordId: string, data: Record<string, unknown>) =>
    api.put(`/dns/accounts/${id}/zones/${encodeURIComponent(zone)}/records/${encodeURIComponent(recordId)}`, data),
  deleteRecord: (id: number, zone: string, recordId: string, confirm = false) =>
    api.delete(`/dns/accounts/${id}/zones/${encodeURIComponent(zone)}/records/${encodeURIComponent(recordId)}`, {
      params: confirm ? { confirm: true } : undefined,
    }),
}

export const ssllabs = {
  hosts: (certId: number) => api.get(`/certificates/${certId}/ssllabs/hosts`),
  listScans: (certId: number) => api.get(`/certificates/${certId}/ssllabs/scans`),
  getScan: (certId: number, scanId: number) => api.get(`/certificates/${certId}/ssllabs/scans/${scanId}`),
  startScan: (certId: number, host: string) => api.post(`/certificates/${certId}/ssllabs/scans`, { host }),
  pollScan: (certId: number, scanId: number) => api.post(`/certificates/${certId}/ssllabs/scans/${scanId}/poll`),
  deleteScan: (certId: number, scanId: number) => api.delete(`/certificates/${certId}/ssllabs/scans/${scanId}`),
}

export const edge = {
  globalOptions: () => api.get('/haproxy/global-options'),
  updateGlobalOptions: (data: Record<string, unknown>[]) => api.put('/haproxy/global-options', data),
}

export const settings = {
  list: () => api.get('/settings'),
  get: (key: string) => api.get(`/settings/${key}`),
  update: (key: string, data: Record<string, unknown>) => api.put(`/settings/${key}`, data),
  angieTuning: () => api.get('/settings/angie/tuning'),
  updateAngieTuning: (values: Record<string, string | null>) => api.put('/settings/angie/tuning', { values }),
  getMaxmindLicenseKey: () => api.get('/settings/maxmind/license-key'),
  updateMaxmindLicenseKey: (data: Record<string, unknown>) => api.put('/settings/maxmind/license-key', data),
  downloadGeoip: () => api.post('/settings/geoip/download'),
  getGeoipStatus: () => api.get('/settings/geoip/status'),
}

export const geoip = {
  lookupAsn: (ip: string) => api.get(`/geoip/asn?ip=${encodeURIComponent(ip)}`),
}

export const ciphers = {
  list: () => api.get('/ciphers'),
  create: (data: Record<string, unknown>) => api.post('/ciphers', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/ciphers/${id}`, data),
  remove: (id: number) => api.delete(`/ciphers/${id}`),
}

export const backends = {
  list: () => api.get('/backends'),
  create: (data: Record<string, unknown>) => api.post('/backends', data),
  get: (id: number) => api.get(`/backends/${id}`),
  update: (id: number, data: Record<string, unknown>) => api.put(`/backends/${id}`, data),
  remove: (id: number) => api.delete(`/backends/${id}`),
  setHealthChecks: (ids: number[], enabled: boolean) => api.put('/backends/health-checks', { backend_ids: ids, enabled }),
  addServer: (id: number, data: Record<string, unknown>) => api.post(`/backends/${id}/servers`, data),
  updateServer: (id: number, data: Record<string, unknown>) => api.put(`/servers/${id}`, data),
  removeServer: (id: number) => api.delete(`/servers/${id}`),
}

export const fcgiApps = {
  list: () => api.get('/fcgi-apps'),
  create: (data: Record<string, unknown>) => api.post('/fcgi-apps', data),
  get: (id: number) => api.get(`/fcgi-apps/${id}`),
  update: (id: number, data: Record<string, unknown>) => api.put(`/fcgi-apps/${id}`, data),
  remove: (id: number) => api.delete(`/fcgi-apps/${id}`),
}

export const listeners = {
  list: () => api.get('/listeners'),
  create: (data: Record<string, unknown>) => api.post('/listeners', data),
  get: (id: number) => api.get(`/listeners/${id}`),
  update: (id: number, data: Record<string, unknown>) => api.put(`/listeners/${id}`, data),
  remove: (id: number) => api.delete(`/listeners/${id}`),
}

export const backendRules = {
  list: (listener_id?: number) => api.get('/backend-rules', { params: { listener_id } }),
  create: (data: Record<string, unknown>) => api.post('/backend-rules', data),
  get: (id: number) => api.get(`/backend-rules/${id}`),
  update: (id: number, data: Record<string, unknown>) => api.put(`/backend-rules/${id}`, data),
  remove: (id: number) => api.delete(`/backend-rules/${id}`),
  reorder: (orderedIds: number[]) => api.put('/backend-rules/reorder', { ordered_ids: orderedIds }),
}

export const securityLists = {
  network: {
    list: () => api.get('/security-lists/network'),
    create: (data: Record<string, unknown>) => api.post('/security-lists/network', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/security-lists/network/${id}`, data),
    remove: (id: number, force = false) => api.delete(`/security-lists/network/${id}`, { params: { force } }),
    entries: {
      list: (lid: number) => api.get(`/security-lists/network/${lid}/entries`),
      create: (lid: number, data: Record<string, unknown>) => api.post(`/security-lists/network/${lid}/entries`, data),
      addMany: (lid: number, entries: { value: string; note?: string | null }[]) => api.post(`/security-lists/network/${lid}/entries/batch`, { entries }),
      update: (lid: number, eid: number, data: Record<string, unknown>) => api.put(`/security-lists/network/${lid}/entries/${eid}`, data),
      remove: (lid: number, eid: number) => api.delete(`/security-lists/network/${lid}/entries/${eid}`),
    },
  },
  asn: {
    list: () => api.get('/security-lists/asn'),
    create: (data: Record<string, unknown>) => api.post('/security-lists/asn', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/security-lists/asn/${id}`, data),
    remove: (id: number, force = false) => api.delete(`/security-lists/asn/${id}`, { params: { force } }),
    entries: {
      list: (lid: number) => api.get(`/security-lists/asn/${lid}/entries`),
      create: (lid: number, data: Record<string, unknown>) => api.post(`/security-lists/asn/${lid}/entries`, data),
      addMany: (lid: number, entries: { value: string; note?: string | null }[]) => api.post(`/security-lists/asn/${lid}/entries/batch`, { entries }),
      update: (lid: number, eid: number, data: Record<string, unknown>) => api.put(`/security-lists/asn/${lid}/entries/${eid}`, data),
      remove: (lid: number, eid: number) => api.delete(`/security-lists/asn/${lid}/entries/${eid}`),
    },
  },
  geo: {
    list: () => api.get('/security-lists/geo'),
    countries: () => api.get('/security-lists/geo/countries'),
    create: (data: Record<string, unknown>) => api.post('/security-lists/geo', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/security-lists/geo/${id}`, data),
    remove: (id: number) => api.delete(`/security-lists/geo/${id}`),
    entries: {
      list: (lid: number) => api.get(`/security-lists/geo/${lid}/entries`),
      create: (lid: number, data: Record<string, unknown>) => api.post(`/security-lists/geo/${lid}/entries`, data),
      addMany: (lid: number, entries: { value: string; note?: string | null }[]) => api.post(`/security-lists/geo/${lid}/entries/batch`, { entries }),
      update: (lid: number, eid: number, data: Record<string, unknown>) => api.put(`/security-lists/geo/${lid}/entries/${eid}`, data),
      remove: (lid: number, eid: number) => api.delete(`/security-lists/geo/${lid}/entries/${eid}`),
    },
  },
  ja4: {
    list: () => api.get('/security-lists/ja4'),
    create: (data: Record<string, unknown>) => api.post('/security-lists/ja4', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/security-lists/ja4/${id}`, data),
    remove: (id: number, force = false) => api.delete(`/security-lists/ja4/${id}`, { params: { force } }),
    entries: {
      list: (lid: number) => api.get(`/security-lists/ja4/${lid}/entries`),
      create: (lid: number, data: Record<string, unknown>) => api.post(`/security-lists/ja4/${lid}/entries`, data),
      addMany: (lid: number, entries: { value: string; note?: string | null }[]) => api.post(`/security-lists/ja4/${lid}/entries/batch`, { entries }),
      update: (lid: number, eid: number, data: Record<string, unknown>) => api.put(`/security-lists/ja4/${lid}/entries/${eid}`, data),
      remove: (lid: number, eid: number) => api.delete(`/security-lists/ja4/${lid}/entries/${eid}`),
    },
  },
  pattern: {
    list: () => api.get('/security-lists/pattern'),
    create: (data: Record<string, unknown>) => api.post('/security-lists/pattern', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/security-lists/pattern/${id}`, data),
    remove: (id: number) => api.delete(`/security-lists/pattern/${id}`),
    entries: {
      list: (lid: number) => api.get(`/security-lists/pattern/${lid}/entries`),
      create: (lid: number, data: Record<string, unknown>) => api.post(`/security-lists/pattern/${lid}/entries`, data),
      addMany: (lid: number, entries: { value: string; note?: string | null }[]) => api.post(`/security-lists/pattern/${lid}/entries/batch`, { entries }),
      update: (lid: number, eid: number, data: Record<string, unknown>) => api.put(`/security-lists/pattern/${lid}/entries/${eid}`, data),
      remove: (lid: number, eid: number) => api.delete(`/security-lists/pattern/${lid}/entries/${eid}`),
    },
  },
  feeds: {
    list: () => api.get('/security-lists/feeds'),
    create: (data: Record<string, unknown>) => api.post('/security-lists/feeds', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/security-lists/feeds/${id}`, data),
    remove: (id: number, deleteList = false) => api.delete(`/security-lists/feeds/${id}`, { params: { delete_list: deleteList } }),
    refresh: (id: number) => api.post(`/security-lists/feeds/${id}/refresh`),
  },
  catalog: {
    list: () => api.get('/security-lists/catalog'),
    subscribe: (id: string, data: Record<string, unknown>) => api.post(`/security-lists/catalog/${id}/subscribe`, data),
  },
}

export const securityRules = {
  list: () => api.get('/security-rules'),
  create: (data: Record<string, unknown>) => api.post('/security-rules', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/security-rules/${id}`, data),
  remove: (id: number) => api.delete(`/security-rules/${id}`),
  reorder: (orderedIds: number[]) => api.put('/security-rules/reorder', { ordered_ids: orderedIds }),
  /** With an action, also whether a rule with it can be saved. */
  validate: (expression: string, action?: string) => api.post('/security-rules/validate', { expression, action }),
}

export const riskRules = {
  list: (rulesetId?: number) => api.get('/risk-rules', { params: rulesetId ? { ruleset_id: rulesetId } : {} }),
  create: (data: Record<string, unknown>) => api.post('/risk-rules', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/risk-rules/${id}`, data),
  remove: (id: number) => api.delete(`/risk-rules/${id}`),
  validate: (expression: string) => api.post('/risk-rules/validate', { expression }),
  seedBaseline: () => api.post('/risk-rules/seed-baseline'),
}

export const verifiedBots = {
  list: () => api.get('/verified-bots'),
  create: (data: Record<string, unknown>) => api.post('/verified-bots', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/verified-bots/${id}`, data),
  remove: (id: number) => api.delete(`/verified-bots/${id}`),
  test: (data: Record<string, unknown>) => api.post('/verified-bots/test', data),
}

export const riskRulesets = {
  list: () => api.get('/risk-rulesets'),
  create: (data: Record<string, unknown>) => api.post('/risk-rulesets', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/risk-rulesets/${id}`, data),
  remove: (id: number, force?: boolean) => api.delete(`/risk-rulesets/${id}`, { params: force ? { force: true } : {} }),
}

export const wafRules = {
  list: () => api.get('/waf-rules'),
  create: (data: Record<string, unknown>) => api.post('/waf-rules', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/waf-rules/${id}`, data),
  remove: (id: number) => api.delete(`/waf-rules/${id}`),
  reorder: (orderedIds: number[]) => api.put('/waf-rules/reorder', { ordered_ids: orderedIds }),
  export: () => api.get('/waf/rules/export'),
  import: (data: Record<string, unknown>) => api.post('/waf/rules/import', data),
  refreshRuleSet: (id: number) => api.post(`/waf/rules/${id}/refresh-rule-set`),
}

export const wafExceptions = {
  list: () => api.get('/waf-exceptions'),
  create: (data: Record<string, unknown>) => api.post('/waf-exceptions', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/waf-exceptions/${id}`, data),
  remove: (id: number) => api.delete(`/waf-exceptions/${id}`),
  reorder: (orderedIds: number[]) => api.put('/waf-exceptions/reorder', { ordered_ids: orderedIds }),
  options: () => api.get('/waf/exception-options'),
  preview: (data: Record<string, unknown>) => api.post('/waf/exceptions/preview', data),
}

export const waf = {
  logs: (limit = 100, { module, result, listener, search }: { module?: string; result?: string; listener?: string; search?: string } = {}) =>
    api.get('/waf/logs', { params: { limit, module: module || undefined, result: result || undefined, listener: listener || undefined, search: search || undefined } }),
  health: () => api.get('/waf/health'),
  ruleVersions: {
    list: (waf_rule_id?: number) => api.get('/waf/rule-versions', { params: { waf_rule_id } }),
    snapshot: (id: number, version: string) => api.post(`/waf/rules/${id}/snapshot?version=${encodeURIComponent(version)}`),
    restore: (id: number, versionId: number) => api.post(`/waf/rules/${id}/restore/${versionId}`),
    remove: (versionId: number) => api.delete(`/waf/rule-versions/${versionId}`),
    getMax: () => api.get('/waf/rule-versions/max'),
    setMax: (value: number) => api.put('/waf/rule-versions/max', { value: String(value) }),
  },
  crs: {
    status: () => api.get('/waf/crs/status'),
    download: () => api.post('/waf/crs/download'),
    snapshots: () => api.get('/waf/crs/snapshots'),
    rollback: (snapshotId: number) => api.post(`/waf/crs/rollback/${snapshotId}`),
    deleteSnapshot: (snapshotId: number) => api.delete(`/waf/crs/snapshots/${snapshotId}`),
    setPinnedVersion: (version: string) => api.put('/waf/crs/pinned-version', { value: version }),
  },
  vpatches: {
    list: () => api.get('/waf/vpatches'),
    get: (id: string) => api.get(`/waf/vpatches/${encodeURIComponent(id)}`),
    update: (id: string, data: { enabled?: boolean; mode?: 'block' | 'detect'; excluded_listener_ids?: number[] }) =>
      api.put(`/waf/vpatches/${encodeURIComponent(id)}`, data),
    bulk: (data: { pack_ids?: string[]; severities?: string[]; only_new?: boolean; only_off?: boolean; enabled?: boolean; mode?: 'block' | 'detect' }) =>
      api.post('/waf/vpatches/bulk', data),
    seen: (packIds?: string[]) => api.post('/waf/vpatches/seen', packIds ? { pack_ids: packIds } : {}),
  },
}

export const rateLimits = {
  list: () => api.get('/rate-limits'),
  create: (data: Record<string, unknown>) => api.post('/rate-limits', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/rate-limits/${id}`, data),
  remove: (id: number) => api.delete(`/rate-limits/${id}`),
  reorder: (orderedIds: number[]) => api.put('/rate-limits/reorder', { ordered_ids: orderedIds }),
  validate: (expression: string) => api.post('/rate-limits/validate', { expression }),
}

export const redirects = {
  list: () => api.get('/redirects'),
  create: (data: Record<string, unknown>) => api.post('/redirects', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/redirects/${id}`, data),
  reorder: (orderedIds: number[]) => api.put('/redirects/reorder', { ordered_ids: orderedIds }),
  remove: (id: number) => api.delete(`/redirects/${id}`),
}

export const rewrites = {
  list: () => api.get('/rewrites'),
  create: (data: Record<string, unknown>) => api.post('/rewrites', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/rewrites/${id}`, data),
  reorder: (orderedIds: number[]) => api.put('/rewrites/reorder', { ordered_ids: orderedIds }),
  remove: (id: number) => api.delete(`/rewrites/${id}`),
}

export const responseTransforms = {
  list: () => api.get('/resp-transforms'),
  create: (data: Record<string, unknown>) => api.post('/resp-transforms', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/resp-transforms/${id}`, data),
  remove: (id: number) => api.delete(`/resp-transforms/${id}`),
  reorder: (orderedIds: number[]) => api.put('/resp-transforms/reorder', { ordered_ids: orderedIds }),
  preview: (data: Record<string, unknown>) => api.post('/resp-transforms/preview', data),
}

export const responseHeaders = {
  list: () => api.get('/response-headers'),
  create: (data: Record<string, unknown>) => api.post('/response-headers', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/response-headers/${id}`, data),
  remove: (id: number) => api.delete(`/response-headers/${id}`),
  /** The Strict-Transport-Security header of several backends at once. */
  setHsts: (data: Record<string, unknown>) => api.put('/response-headers/hsts', data),
}

export const requestHeaders = {
  list: () => api.get('/request-headers'),
  create: (data: Record<string, unknown>) => api.post('/request-headers', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/request-headers/${id}`, data),
  remove: (id: number) => api.delete(`/request-headers/${id}`),
}

export interface VectorSink {
  id: number
  name: string
  type: string
  sources: string[]
  options: Record<string, unknown>
  enabled: boolean
}

export const vector = {
  pipeline: () => api.get('/vector/pipeline'),
  listSinks: () => api.get('/vector/sinks'),
  createSink: (data: Record<string, unknown>) => api.post('/vector/sinks', data),
  updateSink: (id: number, data: Record<string, unknown>) => api.put(`/vector/sinks/${id}`, data),
  removeSink: (id: number) => api.delete(`/vector/sinks/${id}`),
  testSink: (data: Record<string, unknown>) => api.post('/vector/sinks/test', data),
  preview: () => api.get('/vector/preview'),
  validate: () => api.post('/vector/validate'),
  restart: () => api.post('/vector/restart'),
}

export const logs = {
  recent: (limit = 100) => api.get(`/logs/recent?limit=${limit}`),
  health: () => api.get('/logs/health'),
}

export const errorPages = {
  list: () => api.get('/error-pages'),
  create: (data: Record<string, unknown>) => api.post('/error-pages', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/error-pages/${id}`, data),
  remove: (id: number) => api.delete(`/error-pages/${id}`),
  preview: (id: number) => api.get(`/error-pages/${id}/preview`),
}

export const users = {
  list: () => api.get('/users'),
  create: (data: Record<string, unknown>) => api.post('/users', data),
  update: (id: number, data: Record<string, unknown>) => api.put(`/users/${id}`, data),
  remove: (id: number) => api.delete(`/users/${id}`),
}

export interface AuditEventFilters {
  username?: string
  action?: string
  resource?: string
  ip?: string
  hasSnapshot?: boolean
}

export interface AuditEventFilterOptions {
  usernames: string[]
  actions: string[]
  resource_types: string[]
  ip_addresses: string[]
}

export interface AuditEvent {
  id: number
  created_at: string
  user_id: number | null
  username: string | null
  action: string
  method: string
  path: string
  resource_type: string | null
  resource_id: string | null
  status_code: number | null
  ip_address: string | null
  payload: Record<string, unknown> | null
  snapshot_id: number | null
  config_change: boolean
  snapshot_comment: string | null
  snapshot_created_at: string | null
}

export const auditEvents = {
  list: (limit = 100, filters?: AuditEventFilters, fromDate?: string, toDate?: string) =>
    api.get('/audit-events', {
      params: {
        limit,
        username: filters?.username,
        action: filters?.action,
        resource: filters?.resource,
        ip_address: filters?.ip,
        has_snapshot: filters?.hasSnapshot,
        from: fromDate,
        to: toDate,
      },
    }),
  filterOptions: () => api.get('/audit-events/filters'),
  export: (fromDate?: string, toDate?: string, filters?: AuditEventFilters) =>
    api.get('/audit-events/export', {
      params: {
        from: fromDate,
        to: toDate,
        username: filters?.username,
        action: filters?.action,
        resource: filters?.resource,
        ip_address: filters?.ip,
        has_snapshot: filters?.hasSnapshot,
      },
      responseType: 'blob',
    }),
}

export const systemBackup = {
  export: (includeSecrets: boolean, includeMetrics: boolean, password?: string) =>
    api.get('/system/export', {
      params: {
        include_secrets: includeSecrets,
        include_metrics: includeMetrics,
        password: password || undefined,
      },
      responseType: 'blob',
    }),
  restore: (file: File, password?: string) => {
    const formData = new FormData()
    formData.append('file', file)
    if (password) formData.append('password', password)
    return api.post('/system/restore', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  terraformExport: (
    includeSecrets: boolean,
    options?: {
      includeCerts?: boolean
      includeUsersIdentities?: boolean
      includeSystemSecrets?: boolean
    },
  ) =>
    api.get('/system/export-terraform', {
      params: {
        include_secrets: includeSecrets,
        include_certs: options?.includeCerts ?? false,
        include_users_identities: options?.includeUsersIdentities ?? false,
        include_system_secrets: options?.includeSystemSecrets ?? false,
      },
      responseType: 'blob',
    }),
}

export const pageProtect = {
  settings: {
    get: () => api.get('/page-protect/settings'),
    update: (data: Record<string, unknown>) => api.put('/page-protect/settings', data),
  },
  policies: {
    list: () => api.get('/page-protect/policies'),
    create: (data: Record<string, unknown>) => api.post('/page-protect/policies', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/page-protect/policies/${id}`, data),
    remove: (id: number) => api.delete(`/page-protect/policies/${id}`),
  },
  reports: {
    list: (params?: Record<string, unknown>) => api.get('/page-protect/reports', { params }),
    export: () => api.get('/page-protect/reports/export', { responseType: 'blob' }),
    clear: (params?: Record<string, unknown>) => api.delete('/page-protect/reports', { params }),
  },
  scripts: {
    list: (params?: Record<string, unknown>) => api.get('/page-protect/scripts', { params }),
    create: (data: Record<string, unknown>) => api.post('/page-protect/scripts', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/page-protect/scripts/${id}`, data),
    remove: (id: number) => api.delete(`/page-protect/scripts/${id}`),
    check: (id: number) => api.post(`/page-protect/scripts/${id}/check`),
    // Refused (409) when the asset has other content by now than the hashes given.
    approve: (id: number, data: { hash?: string | null; client_hash?: string | null; note?: string }) =>
      api.post(`/page-protect/scripts/${id}/approve`, data),
    approveMany: (ids: number[]) => api.post('/page-protect/scripts/approve', { ids }),
    ignoreMany: (ids: number[], ignored: boolean) => api.post('/page-protect/scripts/ignore', { ids, ignored }),
    changes: (id: number) => api.get(`/page-protect/scripts/${id}/changes`),
    pages: (id: number) => api.get(`/page-protect/scripts/${id}/pages`),
    checkAll: () => api.post('/page-protect/scripts/check-all'),
    content: (id: number) => api.get(`/page-protect/scripts/${id}/content`, { responseType: 'text' }),
    clientContent: (id: number) => api.get(`/page-protect/scripts/${id}/client-content`),
    // LLM refinement can take a while; allow up to the backend's provider timeout.
    analyze: (id: number) => api.post(`/page-protect/scripts/${id}/analyze`, null, { timeout: 300_000 }),
    analyzeAll: () => api.post('/page-protect/scripts/analyze-all'),
    analyses: (id: number) => api.get(`/page-protect/scripts/${id}/analyses`),
    variants: (id: number) => api.get(`/page-protect/scripts/${id}/variants`),
    // Merging can touch many rows; dry run (default) only reports what would merge.
    consolidate: (dryRun: boolean = true) => api.post('/page-protect/scripts/consolidate', { dry_run: dryRun }, { timeout: 120_000 }),
  },
  domainRules: {
    list: (params?: { source?: string; q?: string }) => api.get('/page-protect/domain-rules', { params }),
    create: (data: DomainRuleInput) => api.post('/page-protect/domain-rules', data),
    update: (id: number, data: Partial<DomainRuleInput>) => api.put(`/page-protect/domain-rules/${id}`, data),
    remove: (id: number) => api.delete(`/page-protect/domain-rules/${id}`),
    test: (url: string) => api.post('/page-protect/domain-rules/test', { url }),
    reanalyze: (pattern: string) => api.post('/page-protect/domain-rules/reanalyze', { pattern }),
  },
  exclusions: {
    list: () => api.get('/page-protect/exclusions'),
    create: (data: ExclusionInput) => api.post('/page-protect/exclusions', data),
    update: (id: number, data: Partial<ExclusionInput>) => api.put(`/page-protect/exclusions/${id}`, data),
    remove: (id: number) => api.delete(`/page-protect/exclusions/${id}`),
    test: (url: string, resourceType?: string | null) =>
      api.post('/page-protect/exclusions/test', { url, resource_type: resourceType || null }),
    // Dry run (default) only reports what would be removed or ignored.
    purge: (dryRun: boolean = true) => api.post('/page-protect/exclusions/purge', { dry_run: dryRun }, { timeout: 120_000 }),
  },
  stats: () => api.get('/page-protect/stats'),
  alerts: {
    get: () => api.get('/page-protect/alerts/settings'),
    update: (data: { webhook_url?: string; events?: string[] }) => api.put('/page-protect/alerts/settings', data),
    newSecret: () => api.post('/page-protect/alerts/secret'),
    test: () => api.post('/page-protect/alerts/test'),
  },
  baseline: {
    get: () => api.get('/page-protect/baseline'),
    start: (note: string) => api.post('/page-protect/baseline/start', { note }),
    stop: () => api.post('/page-protect/baseline/stop'),
    clear: () => api.delete('/page-protect/baseline'),
  },
  recommend: (backendIds?: number[]) =>
    api.get('/page-protect/recommend', { params: backendIds?.length ? { backend_ids: backendIds.join(',') } : {} }),
  // One model call; allow up to the backend's provider timeout.
  recommendReview: (data: { directives?: Record<string, string[]>; backend_ids?: number[] | null }) =>
    api.post('/page-protect/recommend/review', data, { timeout: 300_000 }),
}

export interface ExclusionInput {
  match_type: 'exact' | 'starts_with' | 'ends_with' | 'contains' | 'wildcard' | 'domain'
  pattern: string
  resource_type?: string | null
  action: 'drop' | 'ignore'
  enabled?: boolean
  note?: string | null
}

export interface DomainRuleInput {
  pattern: string
  category: string
  trust: 'vendor' | 'neutral' | 'bad'
  note?: string | null
  enabled?: boolean
}

export type AiProvider =
  | 'openai'
  | 'anthropic'
  | 'google'
  | 'xai'
  | 'openrouter'
  | 'mistral'
  | 'deepseek'
  | 'groq'
  | 'oneminai'
  | 'openai_compatible'

export interface AiCredentialInput {
  provider: AiProvider
  api_key?: string
  label?: string | null
  base_url?: string | null
  default_model?: string | null
  enabled?: boolean
}

export const ai = {
  status: () => api.get('/ai/status'),
  models: (provider?: string) => api.get('/ai/models', { params: provider ? { provider } : {} }),
  settings: {
    get: () => api.get('/ai/settings'),
    update: (data: Record<string, unknown>) => api.put('/ai/settings', data),
  },
  credentials: {
    list: () => api.get('/ai/credentials'),
    create: (data: AiCredentialInput) => api.post('/ai/credentials', data),
    update: (id: number, data: Partial<AiCredentialInput>) => api.put(`/ai/credentials/${id}`, data),
    remove: (id: number) => api.delete(`/ai/credentials/${id}`),
    test: (id: number) => api.post(`/ai/credentials/${id}/test`),
  },
  myCredentials: {
    list: () => api.get('/ai/me/credentials'),
    upsert: (data: AiCredentialInput) => api.put('/ai/me/credentials', data),
    remove: (id: number) => api.delete(`/ai/me/credentials/${id}`),
    test: (id: number) => api.post(`/ai/me/credentials/${id}/test`),
  },
}

export interface ChatToolCall {
  id: string
  name: string
  arguments: Record<string, unknown>
  extra?: Record<string, unknown>
}

export interface ChatMessage {
  role: 'user' | 'assistant' | 'tool'
  content: string
  tool_calls?: ChatToolCall[]
  tool_call_id?: string
  name?: string
  is_error?: boolean
}

export type ChatEvent =
  | { type: 'text'; delta: string }
  | { type: 'message'; message: ChatMessage }
  | { type: 'tool_call'; id: string; tool: string; arguments: Record<string, unknown> }
  | {
      type: 'confirm_required'
      token: string
      call_id: string
      tool: string
      arguments: Record<string, unknown>
      destructive: boolean
      description: string
    }
  | { type: 'error'; message: string }
  | { type: 'done'; status: string }

export interface ChatTurnRequest {
  messages: ChatMessage[]
  provider?: AiProvider | null
  model?: string | null
  confirmation?: { token: string; approved: boolean } | null
}

/** Split an SSE buffer into complete ``data:`` events and the unconsumed remainder. */
export function parseSseBuffer(buffer: string): { events: ChatEvent[]; rest: string } {
  const events: ChatEvent[] = []
  const normalized = buffer.replace(/\r\n/g, '\n')
  const blocks = normalized.split('\n\n')
  const rest = blocks.pop() ?? ''
  for (const block of blocks) {
    const data = block
      .split('\n')
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trimStart())
      .join('\n')
    if (!data) continue
    try {
      events.push(JSON.parse(data) as ChatEvent)
    } catch {
      // ignore malformed event
    }
  }
  return { events, rest }
}

/** POST a chat turn and invoke ``onEvent`` for each streamed event. */
export async function streamChat(
  body: ChatTurnRequest,
  onEvent: (ev: ChatEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const token = localStorage.getItem('token')
  const res = await fetch('/api/v1/ai/chat', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
    signal,
  })
  if (!res.ok) {
    let detail = ''
    try {
      const data = await res.json()
      detail = typeof data?.detail === 'string' ? data.detail : ''
    } catch {
      // non-JSON error body
    }
    if (res.status === 403 && detail === 'password_change_required') {
      window.dispatchEvent(new CustomEvent('password-change-required'))
    } else if (res.status === 401 && localStorage.getItem('token') === token) {
      localStorage.removeItem('token')
      clearAiChatStorage()
      window.location.href = '/login'
    }
    throw new Error(detail || `HTTP ${res.status}`)
  }
  if (!res.body) throw new Error('Streaming is not supported by this browser')
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    const { events, rest } = parseSseBuffer(buffer)
    buffer = rest
    events.forEach(onEvent)
  }
  const { events } = parseSseBuffer(buffer + '\n\n')
  events.forEach(onEvent)
}

export const cache = {
  status: () => api.get('/cache/status'),
  listConfigs: () => api.get('/cache/configs'),
  createConfig: (data: Record<string, unknown>) => api.post('/cache/configs', data),
  getConfig: (backendId: number) => api.get(`/cache/configs/${backendId}`),
  updateConfig: (backendId: number, data: Record<string, unknown>) => api.put(`/cache/configs/${backendId}`, data),
  removeConfig: (backendId: number) => api.delete(`/cache/configs/${backendId}`),
  clearBackend: (backendId: number) => api.post(`/cache/${backendId}/clear`),
  clearAll: () => api.post('/cache/clear-all'),
  metrics: (params?: Record<string, unknown>) => api.get('/cache/metrics', { params }),
  listRules: (backendId: number) => api.get(`/cache/configs/${backendId}/rules`),
  createRule: (backendId: number, data: Record<string, unknown>) => api.post(`/cache/configs/${backendId}/rules`, data),
  updateRule: (backendId: number, ruleId: number, data: Record<string, unknown>) => api.put(`/cache/configs/${backendId}/rules/${ruleId}`, data),
  removeRule: (backendId: number, ruleId: number) => api.delete(`/cache/configs/${backendId}/rules/${ruleId}`),
  reorderRules: (backendId: number, ruleIds: number[]) => api.post(`/cache/configs/${backendId}/rules/reorder`, { rule_ids: ruleIds }),
}

export const crowdsec = {
  settings: {
    get: () => api.get('/crowdsec/settings'),
    update: (data: Record<string, unknown>) => api.put('/crowdsec/settings', data),
  },
  test: (data?: Record<string, unknown>) => api.post('/crowdsec/test', data || {}),
  testCti: (data?: Record<string, unknown>) => api.post('/crowdsec/test-cti', data || {}),
  status: () => api.get('/crowdsec/status'),
  decisions: (params?: { q?: string; type?: string }) => api.get('/crowdsec/decisions', { params }),
}

export const captcha = {
  settings: {
    get: () => api.get('/captcha/settings'),
    update: (data: Record<string, unknown>) => api.put('/captcha/settings', data),
  },
  assets: {
    info: () => api.get('/captcha/cap-assets'),
    /** Makes Cap download the widget files and serve them itself. */
    enable: () => api.post('/captcha/cap-assets/enable'),
    validate: (data: Record<string, unknown>) => api.post('/captcha/validate-assets', data),
  },
  /** Asks the provider whether it knows the keys. What is left out is taken from the saved settings. */
  check: (data: { provider: string; site_key?: string; secret?: string }) => api.post('/captcha/check', data),
  stats: {
    list: (params?: Record<string, unknown>) => api.get('/captcha/stats', { params }),
    timeseries: (ruleType: string, ruleId: number, hours?: number) =>
      api.get(`/captcha/stats/${ruleType}/${ruleId}`, { params: hours ? { hours } : {} }),
    events: (params?: Record<string, unknown>) => api.get('/captcha/events', { params }),
  },
  keys: {
    list: () => api.get('/captcha/keys'),
    create: (data: Record<string, unknown>) => api.post('/captcha/keys', data),
    get: (siteKey: string, chartDuration?: string) =>
      api.get(`/captcha/keys/${siteKey}`, { params: chartDuration ? { chart_duration: chartDuration } : {} }),
    updateConfig: (siteKey: string, data: Record<string, unknown>) => api.put(`/captcha/keys/${siteKey}/config`, data),
    /** Challenges are made with this key from now on. Fails with 409 if that takes a new secret. */
    use: (siteKey: string, newSecret = false) => api.post(`/captcha/keys/${siteKey}/use`, { new_secret: newSecret }),
    rotateSecret: (siteKey: string) => api.post(`/captcha/keys/${siteKey}/rotate-secret`),
    delete: (siteKey: string) => api.delete(`/captcha/keys/${siteKey}`),
  },
}

export const apiArmor = {
  settings: {
    get: () => api.get('/api-armor/settings'),
    update: (data: Record<string, unknown>) => api.put('/api-armor/settings', data),
  },
  presets: {
    list: () => api.get('/api-armor/presets'),
    apply: (data?: Record<string, unknown>) => api.post('/api-armor/presets/apply', data || {}),
  },
  discovery: {
    settings: () => api.get('/api-armor/discovery/settings'),
    updateSettings: (data: Record<string, unknown>) => api.put('/api-armor/discovery/settings', data),
    endpoints: (params?: Record<string, unknown>) => api.get('/api-armor/discovery/endpoints', { params }),
    setEndpointState: (id: number, state: 'active' | 'ignored') =>
      api.put(`/api-armor/discovery/endpoints/${id}/state`, null, { params: { state } }),
    diff: () => api.get('/api-armor/discovery/diff'),
    findings: (params?: Record<string, unknown>) => api.get('/api-armor/discovery/findings', { params }),
    ackFinding: (id: number, data: { status?: 'ack' | 'open'; note?: string }) =>
      api.post(`/api-armor/discovery/findings/${id}/ack`, data),
    analyze: () => api.post('/api-armor/discovery/analyze'),
    reset: () => api.post('/api-armor/discovery/reset'),
    openapiSkeleton: (scope: 'shadow' | 'all' = 'shadow') =>
      api.get('/api-armor/discovery/openapi-skeleton', { params: { scope } }),
  },
  specs: {
    list: () => api.get('/api-armor/specs'),
    create: (data: Record<string, unknown>) => api.post('/api-armor/specs', data),
    delete: (id: number) => api.delete(`/api-armor/specs/${id}`),
    schemas: (id: number) => api.get(`/api-armor/specs/${id}/schemas`),
  },
  authPolicies: {
    list: () => api.get('/api-armor/auth-policies'),
    create: (data: Record<string, unknown>) => api.post('/api-armor/auth-policies', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/api-armor/auth-policies/${id}`, data),
    delete: (id: number) => api.delete(`/api-armor/auth-policies/${id}`),
    oidcDiscover: (issuer: string) => api.post('/api-armor/auth-policies/oidc-discover', { issuer }),
  },
  apiKeyLists: {
    list: () => api.get('/api-armor/api-key-lists'),
    get: (id: number) => api.get(`/api-armor/api-key-lists/${id}`),
    create: (data: Record<string, unknown>) => api.post('/api-armor/api-key-lists', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/api-armor/api-key-lists/${id}`, data),
    delete: (id: number) => api.delete(`/api-armor/api-key-lists/${id}`),
    entries: {
      create: (listId: number, data: Record<string, unknown>) => api.post(`/api-armor/api-key-lists/${listId}/entries`, data),
      delete: (listId: number, entryId: number) => api.delete(`/api-armor/api-key-lists/${listId}/entries/${entryId}`),
    },
  },
  schemas: {
    list: (params?: Record<string, unknown>) => api.get('/api-armor/schemas', { params }),
    update: (id: number, data: Record<string, unknown>) => api.put(`/api-armor/schemas/${id}`, data),
    learn: (data: Record<string, unknown>) => api.post('/api-armor/schemas/learn', data),
    delete: (id: number) => api.delete(`/api-armor/schemas/${id}`),
    deleteLearned: () => api.delete('/api-armor/schemas/learned'),
  },
  profiles: {
    list: (params?: Record<string, unknown>) => api.get('/api-armor/profiles', { params }),
    get: (id: number) => api.get(`/api-armor/profiles/${id}`),
    update: (id: number, data: Record<string, unknown>) => api.put(`/api-armor/profiles/${id}`, data),
    finalize: (id: number, minSamples?: number) =>
      api.post(`/api-armor/profiles/${id}/finalize`, {}, { params: minSamples ? { min_samples: minSamples } : {} }),
    delete: (id: number) => api.delete(`/api-armor/profiles/${id}`),
    ingest: (data: Record<string, unknown>) => api.post('/api-armor/profiles/ingest', data),
  },
  anomalies: {
    list: (params?: Record<string, unknown>) => api.get('/api-armor/anomalies', { params }),
    clear: (params?: Record<string, unknown>) => api.delete('/api-armor/anomalies', { params }),
    ingest: (data: Record<string, unknown>) => api.post('/api-armor/anomalies/ingest', data),
  },
}

export const agents = {
  settings: {
    get: () => api.get('/agents/settings'),
    update: (data: Record<string, unknown>) => api.put('/agents/settings', data),
  },
  issuer: {
    get: () => api.get('/agents/issuer'),
    rotate: () => api.post('/agents/issuer/rotate'),
  },
  scopes: {
    list: (params?: Record<string, unknown>) => api.get('/agents/scopes', { params }),
    create: (data: Record<string, unknown>) => api.post('/agents/scopes', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/agents/scopes/${id}`, data),
    delete: (id: number) => api.delete(`/agents/scopes/${id}`),
  },
  bindings: {
    list: (params?: Record<string, unknown>) => api.get('/agents/bindings', { params }),
    create: (data: Record<string, unknown>) => api.post('/agents/bindings', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/agents/bindings/${id}`, data),
    delete: (id: number) => api.delete(`/agents/bindings/${id}`),
    suggestions: (params: { openapi_spec_id?: number; mcp_server_id?: number }) =>
      api.get('/agents/bindings/suggestions', { params }),
    import: (data: Record<string, unknown>) => api.post('/agents/bindings/import', data),
  },
  policies: {
    list: (params?: Record<string, unknown>) => api.get('/agents/policies', { params }),
    create: (data: Record<string, unknown>) => api.post('/agents/policies', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/agents/policies/${id}`, data),
    delete: (id: number) => api.delete(`/agents/policies/${id}`),
    validate: (data: Record<string, unknown>) => api.post('/agents/policies/validate', data),
  },
  approvals: {
    list: (params?: { status?: string; limit?: number }) => api.get('/agents/approvals', { params }),
    get: (id: string) => api.get(`/agents/approvals/${id}`),
    approve: (id: string, note?: string) => api.post(`/agents/approvals/${id}/approve`, { note: note || null }),
    deny: (id: string, note?: string) => api.post(`/agents/approvals/${id}/deny`, { note: note || null }),
  },
  budgets: {
    list: () => api.get('/agents/budgets'),
    create: (data: Record<string, unknown>) => api.post('/agents/budgets', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/agents/budgets/${id}`, data),
    delete: (id: number) => api.delete(`/agents/budgets/${id}`),
    usage: () => api.get('/agents/budgets/usage'),
  },
  events: {
    list: (params?: Record<string, unknown>) => api.get('/agents/events', { params }),
  },
}

export const mcp = {
  teams: {
    list: () => api.get('/mcp/teams'),
    create: (data: Record<string, unknown>) => api.post('/mcp/teams', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/mcp/teams/${id}`, data),
    delete: (id: number) => api.delete(`/mcp/teams/${id}`),
    listMembers: (teamId: number) =>
      api.get(`/mcp/teams/${teamId}/members`),
    addMember: (teamId: number, userId: number) =>
      api.post(`/mcp/teams/${teamId}/members`, { user_id: userId, team_id: teamId }),
    removeMember: (teamId: number, userId: number) =>
      api.delete(`/mcp/teams/${teamId}/members/${userId}`),
  },
  servers: {
    list: () => api.get('/mcp/servers'),
    create: (data: Record<string, unknown>) => api.post('/mcp/servers', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/mcp/servers/${id}`, data),
    delete: (id: number) => api.delete(`/mcp/servers/${id}`),
    test: (id: number) => api.post(`/mcp/servers/${id}/test`),
    refreshCatalog: (id: number) => api.post(`/mcp/servers/${id}/catalog/refresh`),
    replicas: {
      list: (serverId: number) => api.get(`/mcp/servers/${serverId}/replicas`),
      create: (serverId: number, data: Record<string, unknown>) =>
        api.post(`/mcp/servers/${serverId}/replicas`, data),
      update: (serverId: number, replicaId: number, data: Record<string, unknown>) =>
        api.put(`/mcp/servers/${serverId}/replicas/${replicaId}`, data),
      delete: (serverId: number, replicaId: number) =>
        api.delete(`/mcp/servers/${serverId}/replicas/${replicaId}`),
    },
  },
  identities: {
    list: () => api.get('/mcp/identities'),
    create: (data: Record<string, unknown>) => api.post('/mcp/identities', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/mcp/identities/${id}`, data),
    delete: (id: number) => api.delete(`/mcp/identities/${id}`),
    issuePat: (id: number) => api.post(`/mcp/identities/${id}/tokens`),
  },
  auth0: {
    sync: (data: Record<string, unknown>) => api.post('/mcp/auth0/sync', data),
  },
  policies: {
    list: () => api.get('/mcp/policies'),
    create: (data: Record<string, unknown>) => api.post('/mcp/policies', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/mcp/policies/${id}`, data),
    delete: (id: number) => api.delete(`/mcp/policies/${id}`),
    validate: (expression: string) => api.post('/mcp/policies/validate', { expression }),
    builderMetadata: () => api.get('/mcp/policies/builder-metadata'),
  },
  dlpRules: {
    list: () => api.get('/mcp/dlp-rules'),
    create: (data: Record<string, unknown>) => api.post('/mcp/dlp-rules', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/mcp/dlp-rules/${id}`, data),
    delete: (id: number) => api.delete(`/mcp/dlp-rules/${id}`),
  },
  guardrails: {
    list: () => api.get('/mcp/guardrails'),
    create: (data: Record<string, unknown>) => api.post('/mcp/guardrails', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/mcp/guardrails/${id}`, data),
    delete: (id: number) => api.delete(`/mcp/guardrails/${id}`),
  },
  skills: {
    list: () => api.get('/mcp/skills'),
    create: (data: Record<string, unknown>) => api.post('/mcp/skills', data),
    update: (id: number, data: Record<string, unknown>) => api.put(`/mcp/skills/${id}`, data),
    delete: (id: number) => api.delete(`/mcp/skills/${id}`),
    importFromUrl: (data: Record<string, unknown>) => api.post('/mcp/skills/import', data),
    versions: {
      list: (skillId: number) => api.get(`/mcp/skills/${skillId}/versions`),
      create: (skillId: number, data: Record<string, unknown>) =>
        api.post(`/mcp/skills/${skillId}/versions`, data),
    },
    publish: (id: number) => api.post(`/mcp/skills/${id}/publish`),
    rollback: (id: number, version: number) =>
      api.post(`/mcp/skills/${id}/rollback`, null, { params: { version } }),
    export: (id: number) => api.post(`/mcp/skills/${id}/export`, null, { responseType: 'blob' }),
  },
  metrics: {
    get: (params: { from?: string; to?: string; step?: number; breakdown?: string }) =>
      api.get('/mcp/metrics', { params }),
  },
  marketplace: {
    search: (q: string, manager: string = 'npm', limit: number = 20) =>
      api.get('/mcp/marketplace/search', { params: { q, manager, limit } }),
    packageDetails: (manager: string, name: string) =>
      api.get('/mcp/marketplace/packages', { params: { manager, name } }),
    install: (data: Record<string, unknown>) => api.post('/mcp/marketplace/install', data),
    uninstall: (serverId: number) => api.post('/mcp/marketplace/uninstall', { server_id: serverId }),
    discoverEnvVars: (packageManager: string, packageName: string) =>
      api.post('/mcp/marketplace/discover-env-vars', { package_manager: packageManager, package_name: packageName }),
  },
  installations: {
    list: (serverId: number) => api.get(`/mcp/installations/${serverId}`),
  },
  oauth: {
    discover: (serverId: number, url: string, transportType: string = 'streamable_http') =>
      api.post(`/mcp/servers/${serverId}/oauth/discover`, { url, transport_type: transportType }),
    configure: (serverId: number, data: Record<string, unknown>) =>
      api.post(`/mcp/servers/${serverId}/oauth/configure`, data),
    status: (serverId: number) => api.get(`/mcp/servers/${serverId}/oauth/status`),
    authorize: (serverId: number) => api.post(`/mcp/servers/${serverId}/oauth/authorize`),
    disable: (serverId: number) => api.post(`/mcp/servers/${serverId}/oauth/disable`),
  },
  events: {
    list: (params: { from?: string; to?: string; action?: string; method?: string; identity_id?: number; server_id?: number; limit?: number; offset?: number }) =>
      api.get('/mcp/events', { params }),
  },
  sessions: {
    list: (params?: { identity_id?: number }) =>
      api.get('/mcp/sessions', { params }),
    revoke: (sessionId: string) =>
      api.delete(`/mcp/sessions/${sessionId}`),
    revokeIdentity: (identityId: number) =>
      api.post(`/mcp/identities/${identityId}/revoke`),
  },
  config: {
    status: () => api.get('/mcp/config/status'),
    regenerate: () => api.post('/mcp/config/regenerate'),
  },
  alerts: {
    getConfig: () => api.get('/mcp/alerts/config'),
    updateConfig: (data: Record<string, unknown>) => api.put('/mcp/alerts/config', data),
    history: (params?: { limit?: number }) => api.get('/mcp/alerts/history', { params }),
  },
  catalog: {
    get: (serverId: number) => api.get(`/mcp/servers/${serverId}/catalog`),
  },
  gateway: {
    status: () => api.get('/mcp/gateway/status'),
  },
  health: {
    get: (serverId: number) => api.get(`/mcp/servers/${serverId}/health`),
  },
}

export const stickTables = {
  list: () => api.get('/haproxy/tables'),
  get: (name: string, params?: { limit?: number; offset?: number; search?: string }) =>
    api.get(`/haproxy/tables/${encodeURIComponent(name)}`, { params }),
  clearAll: (name: string) => api.delete(`/haproxy/tables/${encodeURIComponent(name)}`),
  clearEntry: (name: string, key: string) =>
    api.delete(`/haproxy/tables/${encodeURIComponent(name)}/entries/${encodeURIComponent(key)}`),
}

export const leakWatch = {
  settings: () => api.get('/leak-watch/settings'),
  updateSettings: (data: Record<string, unknown>) => api.put('/leak-watch/settings', data),
}

export const businessLogic = {
  rules: () => api.get('/business-logic/rules'),
  createRule: (data: Record<string, unknown>) => api.post('/business-logic/rules', data),
  updateRule: (id: number, data: Record<string, unknown>) => api.put(`/business-logic/rules/${id}`, data),
  removeRule: (id: number) => api.delete(`/business-logic/rules/${id}`),
  usage: (id: number) => api.get(`/business-logic/rules/${id}/usage`),
  validateExemption: (expression: string) => api.post('/business-logic/validate-exemption', { expression }),
  pages: () => api.get('/business-logic/pages'),
  logins: () => api.get('/business-logic/logins'),
  createLogin: (data: Record<string, unknown>) => api.post('/business-logic/logins', data),
  updateLogin: (id: number, data: Record<string, unknown>) => api.put(`/business-logic/logins/${id}`, data),
  removeLogin: (id: number) => api.delete(`/business-logic/logins/${id}`),
  events: (params: Record<string, unknown>) => api.get('/business-logic/events', { params }),
}

export const policyAgentDebug = {
  overview: () => api.get('/system/policy-agent'),
}

export const xdpGuard = {
  status: () => api.get('/xdp/status'),
  settings: () => api.get('/xdp/settings'),
  updateSettings: (data: Record<string, unknown>) => api.put('/xdp/settings', data),
}

export const valkey = {
  info: () => api.get('/valkey/info'),
  namespaces: () => api.get('/valkey/namespaces'),
  namespace: (prefix: string, params?: { limit?: number; offset?: number; search?: string }) =>
    api.get(`/valkey/namespaces/${encodeURIComponent(prefix)}`, { params }),
  // `{key:path}` route — encode `/` so it survives the path segment.
  deleteKey: (key: string) => api.delete(`/valkey/keys/${encodeURIComponent(key)}`),
}

export const ha = {
  getConfig: () => api.get('/ha/config'),
  updateConfig: (data: Record<string, unknown>) => api.put('/ha/config', data),
  getHealth: () => api.get('/ha/health'),
  apply: () => api.post('/ha/apply'),
}
