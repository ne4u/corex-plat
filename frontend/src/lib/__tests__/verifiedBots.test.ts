/// <reference types="vitest/globals" />
import type { RateLimit } from '../rateLimits'
import type { RiskRule, RiskRuleset } from '../riskScoring'
import type { SecurityRule } from '../securityRules'
import { botRules, freeSlug, headersOf, IpList, listState, rulesNaming, sampleVisit, usesBots, VerifiedBot } from '../verifiedBots'

const bot = (more: Partial<VerifiedBot>): VerifiedBot => ({
  id: 1, slug: 'x', name: 'X', category: 'custom', enabled: true, user_agent_patterns: ['X/1'], rdns_suffixes: [],
  feed_catalog_ids: [], signature_agents: [], source: 'custom', notes: null, ...more,
})
const list = (id: string, subscription: Partial<NonNullable<IpList['subscription']>> | null): IpList => ({
  id, name: id, list_type: 'network', category: 'trusted',
  subscription: subscription && { enabled: true, last_updated_at: '2026-12-01T00:00:00', last_entry_count: 3, last_error: null, ...subscription },
})

it('knows when an IP list cannot be used', () => {
  const state = (...lists: IpList[]) => listState(bot({ feed_catalog_ids: ['a', 'b'] }), lists)
  expect(state(list('a', {}), list('b', { last_entry_count: 4, last_updated_at: '2026-11-01T00:00:00' })))
    .toEqual({ missing: false, ranges: 7, updated: '2026-11-01T00:00:00', error: null })
  // Never loaded, turned off, not subscribed, no longer in the catalog.
  expect(state(list('a', {}), list('b', { last_entry_count: null, last_error: 'timed out' }))).toMatchObject({ missing: true, error: 'timed out' })
  expect(state(list('a', {}), list('b', { enabled: false })).missing).toBe(true)
  expect(state(list('a', {}), list('b', null)).missing).toBe(true)
  expect(state(list('a', {})).missing).toBe(true)
  // The old addresses stay when an update fails.
  expect(state(list('a', {}), list('b', { last_error: 'HTTP 503' }))).toMatchObject({ missing: false, error: 'HTTP 503' })
})

it('finds the rules that use the result', () => {
  expect(['bot.verified', 'not BOT.verified', 'http.host = "a" and bot.slug = "x"'].every(usesBots)).toBe(true)
  expect([null, '', 'http.user_agent contains "bot.verified"', 'robot.verified'].some(usesBots)).toBe(false)

  const rules = botRules(
    [{ id: 1, name: 'off', enabled: false, expression: 'bot.verified', action: 'block' }, { id: 2, name: 'other', enabled: true, expression: 'ip.src = 1.2.3.4', action: 'block' }] as SecurityRule[],
    [{ id: 1, name: 'risk', enabled: true, expression: 'bot.slug = "x"', points: 30, ruleset_id: 7 }, { id: 2, name: 'unused', enabled: true, expression: 'bot.matched', points: 5, ruleset_id: 8 }] as RiskRule[],
    [{ id: 7, enabled: true }, { id: 8, enabled: false }] as RiskRuleset[],
    [{ id: 1, name: 'limit', enabled: true, expression: 'bot.matched', action: null }, { id: 2, name: 'all', enabled: true, expression: null }] as RateLimit[],
  )
  expect(rules.map(({ kind, name, enabled }) => [kind, name, enabled])).toEqual([
    ['limit', 'limit', true], ['risk', 'risk', true], ['security', 'off', false], ['risk', 'unused', false],
  ])
  expect(rulesNaming(rules, 'x').map(({ name }) => name)).toEqual(['risk'])
  expect(rulesNaming(null, 'x')).toEqual([])
})

it('makes a name for rules that the server takes', () => {
  expect(freeSlug('Büro Monitor #2', [])).toBe('buro-monitor-2')
  expect(freeSlug('GPTBot', ['gptbot', 'gptbot-2'])).toBe('gptbot-3')
  expect(freeSlug('監視', [])).toBe('bot')
  expect(freeSlug(`${'a'.repeat(59)} b`, [])).toBe('a'.repeat(59))
})

it('starts the check with what the bot says about itself', () => {
  expect(sampleVisit(bot({ user_agent_patterns: ['Probe/\\d+', 'Claude-User'] }))).toEqual({ userAgent: 'Claude-User', headers: '' })
  expect(sampleVisit(bot({ user_agent_patterns: [], signature_agents: ['https://a.example'] })).headers).toBe('Signature-Agent: "https://a.example"')
  expect(sampleVisit()).toEqual({ userAgent: '', headers: '' })
  expect(headersOf('Signature-Agent: "https://a.example"\n\nno header\n: x\nSignature:a:b')).toEqual({ 'Signature-Agent': '"https://a.example"', Signature: 'a:b' })
})
