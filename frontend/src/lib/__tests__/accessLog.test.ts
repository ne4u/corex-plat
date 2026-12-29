/// <reference types="vitest/globals" />
import { answeredBy, readableSeconds, readLog, statusClassOf } from '../accessLog'

it('tells requests apart, the newest first', () => {
  const parsed = (request_id: string) => ({ raw: 'x', parsed: { request_id, ts: 'then' } })
  const { entries, skipped } = readLog({ lines: [parsed('a'), parsed('b'), parsed('a'), { raw: 'y', docker_ts: 'now' }], skipped_non_json: 3 })
  expect(entries.map(({ key, time }) => [key, time])).toEqual([['y', 'now'], ['a 1', 'then'], ['b', 'then'], ['a', 'then']])
  expect(skipped).toBe(3)
})

it.each([
  [{ status: '403', status_source: 'edge' }, 'edge'],
  [{ status: '200', status_source: '-', upstream_status: '200' }, 'backend'],
  [{ status: '200', upstream_status: '502, 200' }, 'backend'],
  [{ status: '404', upstream_status: '200' }, null],
  [{ status: '504', upstream_status: '504' }, null],
  [{ status: '301' }, null],
])('says who answered: %o', (fields, by) => {
  expect(answeredBy(fields)).toBe(by)
})

it('reads times and statuses', () => {
  expect(['0.002', '0.9994', '1.5', '', '0.001, 0.200'].map(readableSeconds)).toEqual(['2 ms', '999 ms', '1.50 s', '', '0.001, 0.200'])
  expect([statusClassOf({ status: '404' }), statusClassOf({ status: '-' }), statusClassOf({})]).toEqual(['4xx', undefined, undefined])
})
