/// <reference types="vitest/globals" />
import { LogicLogin, LogicRule, pathParams, splitAddress, withMissing } from '../businessLogic/model'
import { emptyForm, fromPage, needsBody, newRule, problemOf, RuleForm, toForm, toPayload } from '../businessLogic/ruleForm'

const form = (change: Partial<RuleForm> = {}): RuleForm => ({ ...emptyForm(), name: 'x', path: '/a', object_refs: [{ source: 'query', name: 'id' }], ...change })
const requestStep = { ...emptyForm().steps[0], kind: 'request' as const, path: '/otp' }

it.each([
  ['/order.php', '/order.php', []],
  ['https://shop.example/order.php?id=5012&tab=#top', '/order.php', [{ name: 'id', value: '5012' }]],
  ['/index.php?page=invoice&q=a?b', '/index.php', [{ name: 'page', value: 'invoice' }, { name: 'q', value: 'a?b' }]],
  [' orders/5 ', '/orders/5', []],
  ['/my%20page', '/my page', []],
  ['/100%', '/100%', []],
  ['https://shop.example', '/', []],
  ['', '', []],
])('takes apart the address %j', (text, path, fields) => {
  expect(splitAddress(text)).toEqual({ path, fields })
})

it('finds the variable parts of a path', () => {
  expect(pathParams('/users/:id/orders/:order_no/*')).toEqual(['id', 'order_no'])
  expect(pathParams('/time/12:30')).toEqual([])
})

it('keeps chosen entries that are gone among the choices', () => {
  const options = [{ id: 1, name: 'web' }]
  expect(withMissing(options, null)).toEqual(options)
  expect(withMissing(options, [1, 9])).toEqual([...options, { id: 9, name: '#9' }])
})

it.each<[string, Partial<RuleForm>, string | null]>([
  ['claim only', {}, null],
  ['path without the parameter', { object_refs: [{ source: 'path', name: 'id' }] }, 'pathParam'],
  ['path with the parameter, spelled as the server allows', { path: '/users/:ID', object_refs: [{ source: 'path', name: ':id' }] }, null],
  ['a hidden ID of a sequence', { rule_type: 'sequence', object_refs: [{ source: 'path', name: 'id' }], login_ids: [1] }, null],
  ['no login', { rule_type: 'login_match' }, 'login'],
  ['a sequence that starts with a login', { rule_type: 'sequence' }, 'login'],
  ['a sequence that starts with a request', { rule_type: 'sequence', steps: [requestStep] }, null],
  ['statuses that are no numbers', { rule_type: 'sequence', steps: [{ ...requestStep, statuses: '200, ok' }] }, 'statuses'],
  ['tokens instead of logins', { rule_type: 'enumeration', count_by: 'token' }, null],
  ['no limit', { rule_type: 'enumeration', count_by: 'token', max_objects: 0, max_denied: 0 }, 'limit'],
  ['no sign of a refusal', { rule_type: 'enumeration', count_by: 'token', denied_statuses: '' }, 'refusal'],
  ['a refusal by text', { rule_type: 'enumeration', count_by: 'token', denied_statuses: '', denied_texts: 'No access' }, null],
])('knows whether a rule can work: %s', (_, change, key) => {
  expect(problemOf(form(change))?.key ?? null).toBe(key)
})

it.each<[Partial<RuleForm>, boolean]>([
  [{}, false],
  [{ object_refs: [{ source: 'param', name: 'id' }] }, true],
  [{ conditions: [{ source: 'form', name: 'page', value: 'x' }] }, true],
  [{ rule_type: 'unseen' }, true],
  // Its IDs are not in use.
  [{ rule_type: 'sequence', object_refs: [{ source: 'form', name: 'id' }] }, false],
  [{ rule_type: 'sequence', steps: [{ ...requestStep, conditions: [{ source: 'param', name: 'a', value: 'b' }] }] }, true],
])('knows when request bodies are read: %j', (change, expected) => {
  expect(needsBody(form(change))).toBe(expected)
})

it('chooses the login where there is only one to use', () => {
  const login = (id: number, enabled = true) => ({ id, enabled }) as LogicLogin
  expect(newRule([login(1), login(2, false)]).login_ids).toEqual([1])
  expect(newRule([login(1), login(2)]).login_ids).toEqual([])
})

it('starts a rule for a found page', () => {
  const page = { listener_id: 3, hosts: [], path: '/a', conditions: [], object_ref: { source: 'query' as const, name: 'id' }, requests: 1, login_ids: [], verified_tokens: true }
  expect(fromPage(page)).toMatchObject({ rule_type: 'enumeration', count_by: 'token', listener_ids: [3], backend_ids: null, action: 'log' })
})

it('keeps what a rule is for', () => {
  const rule = { ...toPayload(form()), id: 1, listener_ids: [], backend_ids: [4], events_24h: 0, warnings: [] } as unknown as LogicRule
  expect(toForm(rule)).toMatchObject({ listener_ids: null, backend_ids: [4] })
  expect(toPayload(toForm(rule))).toMatchObject({ listener_ids: [], backend_ids: [4] })
})
