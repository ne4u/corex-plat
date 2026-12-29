/// <reference types="vitest/globals" />
import { failed, payloadOf, readable, subjectOf, timeline } from './audit'
import type { AuditEvent } from '../services/api'

const event = (over: Partial<AuditEvent> = {}): AuditEvent => ({
  id: 1, user_id: null, username: 'alex', action: 'update_backend', method: 'PUT', path: '/api/v1/backends/4', resource_type: 'backend', resource_id: '4',
  status_code: 200, ip_address: '10.20.0.14', payload: null, config_change: true, created_at: '2026-12-28T10:00:00Z',
  snapshot_id: null, snapshot_comment: null, snapshot_created_at: null, state: 'pending', ...over,
})
const applied = (id: number, snapshot: number | null, time: string) =>
  event({ id, state: 'applied', snapshot_id: snapshot, snapshot_created_at: time, snapshot_comment: snapshot ? `apply ${snapshot}` : null })

test.each([
  ['update_rate_limit', 'Update rate limit'],
  ['update_waf_rule', 'Update WAF rule'],
  ['totp_setup', 'TOTP setup'],
  ['start_ssllabs_scan', 'Start SSL Labs scan'],
  ['bulk_update_vpatches', 'Bulk update virtual patches'],
  // Names of older events
  ['create_rul', 'Create rule'],
  ['create_change-password', 'Create change password'],
  ['', ''],
])('writes the action %s as %s', (name, expected) => expect(readable(name)).toBe(expected))

test.each([
  [{ payload: { name: 'shop' } }, 'shop #4'],
  [{ payload: null }, '#4'],
  [{ payload: { name: 'shop' }, resource_id: null }, 'shop'],
  [{ resource_id: 'ja4_enabled' }, 'ja4_enabled'],
  // No text to show as a name
  [{ payload: { name: { en: 'shop' } } }, '#4'],
  [{ payload: { name: '  ' }, resource_id: null }, ''],
])('names what was changed: %j', (over, expected) => expect(subjectOf(event(over))).toBe(expected))

test.each([[null, false], [200, false], [302, false], [401, true], [500, true]])('status %s has failed: %s', (status_code, expected) => {
  expect(failed(event({ status_code }))).toBe(expected)
})

describe('the data of a request', () => {
  test.each([
    [{ a: 1 }, '{\n  "a": 1\n}'],
    [{ _list: [1] }, '[\n  1\n]'],
    [{ _raw: 'a=1&b=2' }, 'a=1&b=2'],
    [{ _value: 'on' }, '"on"'],
  ])('%j', (payload, text) => expect(payloadOf(event({ payload }))).toEqual({ text }))

  test('says how much there was if only the beginning is kept', () => {
    expect(payloadOf(event({ payload: { _truncated: true, _size: 20480, _preview: '{"a": ' } }))).toEqual({ text: '{"a": ', size: 20480 })
  })

  test('can be missing', () => expect(payloadOf(event())).toBeNull())
})

describe('the timeline', () => {
  const marks = (events: AuditEvent[]) => timeline(events).map(({ event: { id }, apply }) => [id, apply?.id])

  test('has each apply above the first event it applied', () => {
    expect(marks([event({ id: 9 }), applied(8, 2, 'b'), applied(7, 2, 'b'), applied(6, 1, 'a')])).toEqual([[9, undefined], [8, 2], [7, undefined], [6, 1]])
  })

  test('has one for all that are earlier than the snapshots', () => {
    expect(marks([applied(8, 2, 'b'), applied(7, null, 'b'), applied(6, null, 'b')])).toEqual([[8, 2], [7, null], [6, undefined]])
  })

  test('has none for sign-ins only', () => {
    expect(marks([event({ id: 8, state: null, snapshot_id: 2, snapshot_created_at: 'b' })])).toEqual([[8, undefined]])
  })
})
