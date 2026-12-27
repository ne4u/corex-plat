/// <reference types="vitest/globals" />
import { byPoints, fieldName, freeSlug, readsScore, RiskRule, slugOf } from '../riskScoring'

it('names the fields of a ruleset', () => {
  expect(fieldName('default')).toBe('risk.score')
  expect(fieldName('login_pages', 'rules_hit')).toBe('risk.login_pages.rules_hit')
})

it('makes the same slug as the server', () => {
  expect(['Login pages', '  API / v2! ', '2nd line', '???', 'Ünder'].map(slugOf)).toEqual(['login_pages', 'api_v2', 'rs_2nd_line', 'ruleset', 'nder'])
  expect(freeSlug('API', ['default', 'api', 'api_2'])).toBe('api_3')
  expect(freeSlug('Shop', ['api'])).toBe('shop')
})

it('finds out which expressions read a score', () => {
  expect(readsScore('risk.score > 60', 'default')).toBe(true)
  expect(readsScore('http.host = "a" and (risk.rules_hit contains "x")', 'default')).toBe(true)
  expect(readsScore('risk.api.score > 60', 'default')).toBe(false)
  expect(readsScore('risk.api.hit_density > 5', 'api')).toBe(true)
  expect(readsScore('risk.api_v2.score > 60', 'api')).toBe(false)
  // Only mentioned, not read.
  expect(readsScore('http.request.uri.query contains "risk.score"', 'default')).toBe(false)
  expect(readsScore(null, 'default')).toBe(false)
})

it('sorts by points, then by name', () => {
  const rules = [['b', 5], ['trusted', -15], ['a 10', 5], ['a 9', 5], ['list', 85]].map(([name, points]) => ({ name, points }) as RiskRule)
  expect(rules.sort(byPoints).map((r) => r.name)).toEqual(['list', 'a 9', 'a 10', 'b', 'trusted'])
})
