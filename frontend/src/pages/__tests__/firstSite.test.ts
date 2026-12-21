import { describe, expect, test } from 'vitest'
import { hasConfiguredSite, hasHttpChallengeListener, hasWorkingHttpsListener } from '../firstSite'

const originPool = { id: 1, servers: [{ id: 10 }] }
const issued = { id: 9, provider: 'letsencrypt', not_after: '2030-01-01T00:00:00Z' }

describe('first-site checklist', () => {
  test('a port 443 listener without an origin route is incomplete', () => {
    const listeners = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      certificate_ids: [9],
      default_backend_id: null,
    }]
    expect(hasWorkingHttpsListener(listeners, [originPool], [issued], [])).toBe(false)
  })

  test('an issued certificate and a default backend with an origin complete HTTPS', () => {
    const listeners = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      certificate_ids: [9],
      default_backend_id: 1,
    }]
    expect(hasWorkingHttpsListener(listeners, [originPool], [issued], [])).toBe(true)
  })

  test('a routing rule to a pool with an origin completes HTTPS', () => {
    const listeners = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      certificate_id: 9,
      default_backend_id: null,
    }]
    const rules = [{ listener_id: 2, backend_id: 1, enabled: true }]
    expect(hasWorkingHttpsListener(listeners, [originPool], [issued], rules)).toBe(true)
  })

  test('an empty origin pool does not complete HTTPS', () => {
    const listeners = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      certificate_ids: [9],
      default_backend_id: 1,
    }]
    expect(hasWorkingHttpsListener(listeners, [{ id: 1, servers: [] }], [issued], [])).toBe(false)
  })

  test('Force HTTPS on 443 covers the HTTP challenge without a standalone listener', () => {
    const listeners = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      force_https: true,
      options: {},
    }]
    expect(hasHttpChallengeListener(listeners)).toBe(true)
  })

  test('a custom Force HTTPS source port only counts when it is 80', () => {
    const listeners = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      force_https: true,
      options: { force_https_source_port: 8080 },
    }]
    expect(hasHttpChallengeListener(listeners)).toBe(false)
  })

  test('replacing a standalone HTTP listener with Force HTTPS still covers port 80', () => {
    const before = [{ id: 1, ssl_enabled: false, bind_port: 80, force_https: false }]
    const after = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      force_https: true,
      options: { force_https_source_port: 80 },
    }]
    expect(hasHttpChallengeListener(before)).toBe(true)
    expect(hasHttpChallengeListener(after)).toBe(true)
  })

  test('detects manually configured sites on custom ports, rules, or MCP listeners', () => {
    expect(hasConfiguredSite(
      [{ id: 1, enabled: true, ssl_enabled: true, bind_port: 8443, default_backend_id: 1 }],
      [originPool],
      [],
    )).toBe(true)

    expect(hasConfiguredSite(
      [{ id: 2, enabled: true, ssl_enabled: false, bind_port: 8080, default_backend_id: null }],
      [originPool],
      [{ listener_id: 2, backend_id: 1, enabled: true }],
    )).toBe(true)

    expect(hasConfiguredSite(
      [{ id: 3, enabled: true, protocol: 'mcp', bind_port: 9000, default_backend_id: null }],
      [],
      [],
    )).toBe(true)

    // Redirect-only HTTP companion on 80 is not a site on its own.
    expect(hasConfiguredSite(
      [{ id: 4, enabled: true, ssl_enabled: false, force_https: true, bind_port: 80, default_backend_id: 1 }],
      [originPool],
      [],
    )).toBe(false)
  })

  test('custom uploaded certificates satisfy working HTTPS listener check', () => {
    const customCert = { id: 12, provider: 'custom', not_after: null }
    const listeners = [{
      id: 2,
      ssl_enabled: true,
      bind_port: 443,
      certificate_ids: [12],
      default_backend_id: 1,
    }]
    expect(hasWorkingHttpsListener(listeners, [originPool], [customCert], [])).toBe(true)
  })
})
