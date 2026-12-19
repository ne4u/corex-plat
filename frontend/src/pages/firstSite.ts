/** First-site checklist predicates. Kept pure so the dashboard can share them with tests. */

function enabled(listener: any): boolean {
  return listener?.enabled !== false
}

/** Plaintext port generated for a TLS listener with Force HTTPS. Blank means 80. */
export function forceHttpsSourcePort(listener: any): number | null {
  if (!enabled(listener) || !listener.force_https || !listener.ssl_enabled) return null
  const raw = listener.options?.force_https_source_port
  if (raw == null || raw === '') return 80
  const port = Number(raw)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  return port
}

/** Port 80 is covered by a plaintext listener or a Force HTTPS companion. */
export function hasHttpChallengeListener(listeners: any[]): boolean {
  return listeners.some((listener) => {
    if (!enabled(listener)) return false
    if (!listener.ssl_enabled && Number(listener.bind_port) === 80) return true
    return forceHttpsSourcePort(listener) === 80
  })
}

export function certificateIds(listener: any): number[] {
  let ids = listener?.certificate_ids
  if (typeof ids === 'string') {
    try { ids = JSON.parse(ids) } catch { ids = [] }
  }
  if (!Array.isArray(ids) || ids.length === 0) {
    ids = listener?.certificate_id ? [listener.certificate_id] : []
  }
  return ids.map(Number).filter((id: number) => Number.isInteger(id) && id > 0)
}

function poolHasOrigin(backends: any[], backendId: number | null | undefined): boolean {
  if (!backendId) return false
  const pool = backends.find((backend) => backend.id === backendId)
  return Boolean(pool && (pool.servers || []).length > 0)
}

function routesToOrigin(listener: any, backends: any[], rules: any[]): boolean {
  if (poolHasOrigin(backends, listener.default_backend_id)) return true
  return rules.some((rule) => (
    rule.listener_id === listener.id
    && rule.enabled !== false
    && poolHasOrigin(backends, rule.backend_id)
  ))
}

/**
 * A site is configured once an enabled plaintext port 80 or TLS port 443
 * listener routes to a pool with an origin and the config has been applied.
 */
export function hasConfiguredSite(listeners: any[], backends: any[], rules: any[], applied: boolean): boolean {
  if (!applied) return false
  return listeners.some((listener) => {
    if (!enabled(listener)) return false
    if (listener.force_https && !listener.ssl_enabled) return false
    const port = Number(listener.bind_port)
    const entry = listener.ssl_enabled ? port === 443 : port === 80
    return entry && routesToOrigin(listener, backends, rules)
  })
}

/**
 * A working HTTPS listener terminates TLS on 443, presents an issued
 * Let's Encrypt certificate, and sends traffic to a pool that has an origin.
 */
export function hasWorkingHttpsListener(listeners: any[], backends: any[], certs: any[], rules: any[]): boolean {
  const issued = new Set(
    certs.filter((cert) => cert.provider === 'letsencrypt' && cert.not_after).map((cert) => cert.id),
  )
  return listeners.some((listener) => {
    if (!enabled(listener) || !listener.ssl_enabled || Number(listener.bind_port) !== 443) return false
    if (!certificateIds(listener).some((id) => issued.has(id))) return false
    return routesToOrigin(listener, backends, rules)
  })
}
