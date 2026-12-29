import { describe, expect, it } from 'vitest'
import { envOf, gatewayUrls, isExpired, slugify, toBase64, type Listener } from '../mcp'

const listener = (more: Partial<Listener>): Listener => ({ id: 1, name: 'l', bind_port: 80, protocol: 'http', enabled: true, ssl_enabled: false, options: null, ...more })

describe('MCP gateway helpers', () => {
  it('finds the addresses of the gateway, those with TLS first', () => {
    const on = { mcp_route_enabled: true }
    expect(gatewayUrls([
      listener({ options: on }),
      listener({ bind_port: 8443, ssl_enabled: true, protocol: 'mcp' }),
      listener({ bind_port: 443, ssl_enabled: true, options: on }),
      listener({ bind_port: 81, options: { mcp_route_enabled: false } }),
      listener({ bind_port: 82, options: on, enabled: false }),
      listener({ bind_port: 83, options: on, protocol: 'tcp' }),
    ], 'gw.example.com')).toEqual(['https://gw.example.com:8443/mcp', 'https://gw.example.com/mcp', 'http://gw.example.com/mcp'])
  })

  it.each([['My Jira', 'my-jira'], [' GitHub (EU) ', 'github--eu'], ['a_b', 'a-b'], ['日本', '']])('makes the prefix of "%s"', (name, prefix) => {
    expect(slugify(name)).toBe(prefix)
  })

  it('keeps saved variables, and leaves out new ones without a value', () => {
    expect(envOf([
      { name: 'KEPT', value: '', saved: true }, { name: 'CHANGED', value: 'x', saved: true }, { name: ' NEW ', value: 'y' }, { name: 'EMPTY', value: '' }, { name: '', value: 'z' },
    ])).toEqual({ KEPT: '', CHANGED: 'x', NEW: 'y' })
  })

  it('reads times without a zone as UTC', () => {
    const now = Date.UTC(2026, 0, 1, 12)
    expect(isExpired({ expires_at: '2026-01-01T11:59:00' }, now)).toBe(true)
    expect(isExpired({ expires_at: '2026-01-01T12:01:00' }, now)).toBe(false)
    expect(isExpired({ expires_at: null }, now)).toBe(false)
  })

  it('encodes any bytes', () => {
    expect(toBase64(new Uint8Array([0, 255, 128]))).toBe('AP+A')
  })
})
