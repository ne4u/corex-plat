/// <reference types="vitest/globals" />
import { ArmorBase, byteSize, parseKeys, plainValue, readObject, shares, specTitle, splitSubject, uncovered, valuesOf } from '../apiArmor'

const base = (settings: object, listeners: object[] = []) => ({ settings: { api_armor_backend_ids: [], api_armor_path_patterns: [], ...settings }, listeners }) as unknown as ArmorBase

describe('uncovered', () => {
  test('says what is missing for the chosen scope', () => {
    expect(uncovered(base({ api_armor_scope: 'listener' }, [{ id: 1, name: 'a', options: {} }]))).toBe('listeners')
    expect(uncovered(base({ api_armor_scope: 'listener' }, [{ id: 1, name: 'a', options: { api_armor: true } }]))).toBeNull()
    expect(uncovered(base({ api_armor_scope: 'backend' }))).toBe('backends')
    expect(uncovered(base({ api_armor_scope: 'path', api_armor_backend_ids: [1] }))).toBe('paths')
  })

  test('a TCP listener does not count', () => {
    expect(uncovered(base({ api_armor_scope: 'listener' }, [{ id: 1, name: 'a', mode: 'tcp', options: { api_armor: true } }]))).toBe('listeners')
  })
})

test('shares never hide what is there', () => {
  expect(shares({ '2xx': 9999, '5xx': 1, '3xx': 0 })).toEqual([{ key: '2xx', count: 9999, percent: 99 }, { key: '5xx', count: 1, percent: 1 }])
  expect(shares({ none: 3 })).toEqual([{ key: 'none', count: 3, percent: 100 }])
  expect(shares({})).toEqual([])
})

test('splitSubject takes a finding apart', () => {
  expect(splitSubject('GET api.example.com/users/:id')).toEqual({ method: 'GET', host: 'api.example.com', path: '/users/:id' })
  expect(splitSubject('GET */users')).toEqual({ method: 'GET', host: '', path: '/users' })
  expect(splitSubject('GET /users')).toEqual({ method: 'GET', host: '', path: '/users' })
  expect(splitSubject('something else')).toEqual({ method: '', host: '', path: 'something else' })
})

test('parseKeys reads notes and drops repeated keys', () => {
  expect(parseKeys('abc # mobile app\n\n def \nabc\nk#1')).toEqual([{ value: 'abc', note: 'mobile app' }, { value: 'def', note: null }, { value: 'k#1', note: null }])
})

test('byteSize', () => {
  expect(byteSize(512)).toBe('512 bytes')
  expect(byteSize(1048576)).toBe('1 MiB')
  expect(byteSize(1572864)).toBe('1.5 MiB')
})

test('learned values read as text', () => {
  expect(plainValue('"text/xml"')).toBe('text/xml')
  expect(plainValue('["id", "name"]')).toBe('id, name')
  expect(plainValue('application/json')).toBe('application/json')
  expect(valuesOf({ values: ['["a"]', 'b'], count: 2 })).toEqual(['a', 'b'])
  expect(valuesOf(null)).toEqual([])
})

test('specTitle finds the name in JSON and YAML', () => {
  expect(specTitle('{"info": {"title": "Shop"}}')).toBe('Shop')
  expect(specTitle('openapi: 3.0.0\ninfo:\n  version: "1"\n  title: "Shop API"\npaths: {}\n')).toBe('Shop API')
  expect(specTitle('paths: {}')).toBe('')
})

test('readObject takes JSON objects only', () => {
  expect(readObject('{"a": 1}')).toEqual({ a: 1 })
  expect(readObject('[]')).toBeNull()
  expect(readObject('null')).toBeNull()
  expect(readObject('{')).toBeNull()
})
