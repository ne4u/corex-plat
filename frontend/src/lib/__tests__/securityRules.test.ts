/// <reference types="vitest/globals" />
import { ACTION_GROUPS, actionKey, hasLogSwitch, moveRule, pageProblem, readsResponse } from '../securityRules'

describe('readsResponse', () => {
  it.each([
    ['http.response.status_code = 404', true],
    ['ip.src in $network:office and not (http.response.headers["server"] = "x")', true],
    ['http.request.uri.path = "/a"', false],
    ['http.request.uri.path = "/http.response.status_code"', false],
    ["http.host = 'http.response.a' and http.request.method = 'GET'", false],
    ['http.host = "a\\" http.response.b"', false],
    ['', false],
  ])('%s', (expression, expected) => expect(readsResponse(expression)).toBe(expected))
})

describe('moveRule', () => {
  const ids = [1, 2, 3, 4]
  it.each([
    ['down', 1, 3, [2, 3, 1, 4]],
    ['up', 4, 2, [1, 4, 2, 3]],
    ['one down', 2, 3, [1, 3, 2, 4]],
    ['one up', 3, 2, [1, 3, 2, 4]],
    ['onto itself', 2, 2, ids],
    ['to a rule that is gone', 2, 9, ids],
    ['that is gone', 9, 2, ids],
  ])('%s', (_, moved, target, expected) => expect(moveRule(ids, moved, target)).toEqual(expected))
})

describe('pageProblem', () => {
  const pages = [{ id: 5, code: 403, content_type: 'text/html' }]
  it('says why visitors would see nothing', () => {
    expect(pageProblem({ action: 'custom_response', error_page_id: 5 }, pages)).toBeNull()
    expect(pageProblem({ action: 'custom_response', error_page_id: null }, pages)).toBe('noPage')
    expect(pageProblem({ action: 'custom_response', error_page_id: 6 }, pages)).toBe('pageGone')
    expect(pageProblem({ action: 'custom_response', error_page_id: 6 }, null)).toBeNull()
    expect(pageProblem({ action: 'block', error_page_id: null }, pages)).toBeNull()
  })
})

it('names each action once', () => {
  const all = ACTION_GROUPS.flatMap(({ actions }) => [...actions])
  expect(new Set(all).size).toBe(9)
  expect(actionKey('skip_rules_ratelimit')).toBe('skipRulesRatelimit')
  expect(all.filter((action) => !hasLogSwitch(action))).toEqual(['skip_rules', 'skip_rules_ratelimit', 'skip_rules_waf', 'log'])
})
