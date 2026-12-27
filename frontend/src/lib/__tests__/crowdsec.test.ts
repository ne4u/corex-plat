import { describe, expect, it } from 'vitest'
import { connectionOf, CrowdsecSettings, CrowdsecStatus, formatAgo, formatLeft, originKey, readsCrowdsec, riskPreset, securityPreset, sharedCount, XdpState, xdpProblem } from '../crowdsec'
import { fitsBuilder } from '../expression-parser'

const settings: CrowdsecSettings = { enabled: true, lapi_url: 'http://crowdsec:8080', api_key_configured: true, tls_verify: true, scopes: ['ip'], cti_api_key_configured: false, cti_enabled: false }
const status: CrowdsecStatus = { enabled: true, lapi_url: 'http://crowdsec:8080', cti_enabled: false, last_success_at: 1, last_error: null, cti_last_error: null, cti_cache_size: 0, decision_counts: {} }
const xdp: XdpState = { settings: { enabled: true, mode: 'enforce', mirror_crowdsec: false }, realip_active: false, agent: null, preflight: { ready: true } }

describe('connectionOf', () => {
  it.each([
    ['off', { enabled: false }, null],
    ['off', { enabled: false }, { ...status, enabled: false }],
    ['stillOn', { enabled: false }, status],
    ['noAgent', {}, null],
    ['unapplied', {}, { ...status, enabled: false }],
    ['unapplied', { lapi_url: 'http://other:8080' }, status],
    ['failing', {}, { ...status, last_error: 'refused' }],
    ['connecting', {}, { ...status, last_success_at: null }],
    ['ok', {}, { ...status, lapi_url: 'http://crowdsec:8080/' }],
  ] as [string, Partial<CrowdsecSettings>, CrowdsecStatus | null][])('says %s', (expected, change, live) => {
    expect(connectionOf({ ...settings, ...change }, live)).toBe(expected)
  })
})

describe('xdpProblem', () => {
  it('names what keeps the kernel from dropping', () => {
    const of = (change: object, own: object = {}) => xdpProblem({ ...xdp, ...own, settings: { ...xdp.settings, ...change } })
    expect(xdpProblem(null)).toBe('unknown')
    expect(of({ enabled: false }, { realip_active: true })).toBe('realip')
    expect(of({ enabled: false })).toBe('off')
    expect(of({ mode: 'off' })).toBe('modeOff')
    expect(of({}, { preflight: { ready: false } })).toBe('notReady')
    expect(of({ mode: 'monitor' })).toBeNull()
  })
})

it('finds fields, and no texts that look like them', () => {
  expect(readsCrowdsec('crowdsec.score >= 60 and ip.src = 192.0.2.1')).toBe(true)
  expect(readsCrowdsec('http.host = "crowdsec.example"')).toBe(false)
  expect(readsCrowdsec(null)).toBe(false)
})

it('knows who made a decision', () => {
  expect(['CAPI', 'lists', 'lists:firehol', 'cscli', 'cscli-import', 'console', 'crowdsec', 'appsec', 'x'].map(originKey))
    .toEqual(['community', 'list', 'list', 'manual', 'manual', 'console', 'own', 'own', null])
  expect(sharedCount({ CAPI: 5, 'lists:a': 2, crowdsec: 1 })).toBe(7)
  expect(sharedCount()).toBe(0)
})

it('rounds times down to one unit', () => {
  expect([-3, 59, 119, 120, 7199, 7200, 172799, 172800].map((s) => formatLeft(s, 'en')))
    .toEqual(['0 seconds', '59 seconds', '119 seconds', '2 minutes', '119 minutes', '2 hours', '47 hours', '2 days'])
  expect(formatAgo(-1, 'en')).toBe('now')
  expect(formatAgo(130, 'de')).toBe('vor 2 Minuten')
})

it('offers rules that the builder can show', () => {
  expect([securityPreset('block'), securityPreset('challenge')].map(({ expression, action }) => [expression, action]))
    .toEqual([['crowdsec.decision = "ban"', 'block'], ['crowdsec.decision = "captcha"', 'challenge']])
  for (const { expression } of [securityPreset('block'), securityPreset('challenge'), riskPreset(1)]) {
    expect(readsCrowdsec(expression) && fitsBuilder(expression)).toBe(true)
  }
})
