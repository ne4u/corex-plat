/// <reference types="vitest/globals" />
import { CspReport, groupViolations, matchesOutcome, matchesSearch, periodStart } from '../violations'
import { renameDirective } from '../policyRecommend'

const report = (o: Partial<CspReport>): CspReport => ({
  id: 1, captured_at: '2026-12-26T10:00:00', client_ip: null, document_uri: null, violated_directive: null,
  effective_directive: null, original_policy: null, blocked_uri: null, source_file: null, line_number: null,
  column_number: null, script_sample: null, backend_name: null, ...o,
})

describe('outcome of a group', () => {
  const of = (...dispositions: CspReport['disposition'][]) =>
    groupViolations(dispositions.map((disposition, id) => report({ id, disposition, policy_id: id < 2 ? 7 : null })))[0]

  it('says whether browsers blocked it', () => {
    expect(of('enforce', 'enforce').outcome).toBe('blocked')
    expect(of('report', null).outcome).toBe('reported')
    expect(of('enforce', 'report').outcome).toBe('both')
    expect(of(null, undefined).outcome).toBe('unknown')
    expect(of('report', 'report', 'report').policyIds).toEqual([7])
  })

  it('finds a group with both outcomes under either filter', () => {
    const both = of('enforce', 'report')
    expect([matchesOutcome(both, 'blocked'), matchesOutcome(both, 'reported'), matchesOutcome(both, '')]).toEqual([true, true, true])
    expect(matchesOutcome(of('report'), 'blocked')).toBe(false)
    expect(matchesOutcome(of(null), 'reported')).toBe(false)
  })
})

describe('groupViolations', () => {
  it('goes by what the resource is, not by the fallback an older browser names', () => {
    const fallback = { violated_directive: "default-src 'self'", blocked_uri: 'https://cdn.example.com/a' }
    const groups = groupViolations([
      report({ id: 1, ...fallback, effective_directive: 'img-src' }),
      report({ id: 2, ...fallback, effective_directive: 'script-src' }),
      report({ id: 3, ...fallback, effective_directive: null }),
    ])
    expect(groups.map(g => g.directive)).toEqual(['img-src', 'script-src', 'default-src'])
  })

  it('combines reports of one resource and directive, whatever the query or browser', () => {
    const groups = groupViolations([
      report({ id: 3, captured_at: '2026-12-26T12:00:00', violated_directive: 'script-src', blocked_uri: 'https://cdn.example.com/a.js?v=2', document_uri: 'https://shop.example.com/cart?id=1', client_ip: '192.0.2.1' }),
      report({ id: 2, violated_directive: "script-src 'self' https://x.example", blocked_uri: 'https://cdn.example.com/a.js?v=1', document_uri: 'https://shop.example.com/cart?id=2', client_ip: '192.0.2.1' }),
      report({ id: 1, violated_directive: 'script-src', blocked_uri: 'https://cdn.example.com/a.js', document_uri: 'https://shop.example.com/', client_ip: '192.0.2.2' }),
    ])
    expect(groups).toHaveLength(1)
    expect(groups[0]).toMatchObject({
      directive: 'script-src',
      blocked: 'https://cdn.example.com/a.js',
      lastSeen: '2026-12-26T12:00:00',
      pages: ['shop.example.com/cart', 'shop.example.com/'],
      clients: 2,
    })
    expect(groups[0].reports.map(r => r.id)).toEqual([3, 2, 1])
  })

  it('keeps directives apart and copes with missing fields', () => {
    const groups = groupViolations([
      report({ id: 1, effective_directive: 'img-src', blocked_uri: 'data' }),
      report({ id: 2, violated_directive: 'font-src', blocked_uri: 'data' }),
      report({ id: 3 }),
    ])
    expect(groups.map(g => [g.directive, g.blocked, g.pages.length, g.clients])).toEqual([
      ['img-src', 'data', 0, 0], ['font-src', 'data', 0, 0], ['', '', 0, 0],
    ])
  })
})

it('searches the resource, the page and the client', () => {
  const r = report({ blocked_uri: 'https://CDN.example.com/a.js', document_uri: 'https://shop.example.com/', client_ip: '192.0.2.1' })
  expect(['cdn.', 'SHOP', '192.0.2', '  '].every(q => matchesSearch(r, q))).toBe(true)
  expect(matchesSearch(r, 'other')).toBe(false)
})

it('gives the start of a period in UTC without a zone, and none for all reports', () => {
  expect(periodStart('24h', Date.UTC(2026, 11, 26, 8))).toBe('2026-12-25T08:00:00')
  expect(periodStart('')).toBeUndefined()
})

it('renames a directive in place and never over another one', () => {
  const d = { 'default-src': ["'self'"], 'img-src': ['data:'], 'script-src': ['https://a.example'] }
  expect(Object.entries(renameDirective(d, 'img-src', 'font-src'))).toEqual([
    ['default-src', ["'self'"]], ['font-src', ['data:']], ['script-src', ['https://a.example']],
  ])
  expect(renameDirective(d, 'img-src', 'script-src')).toBe(d)
})
