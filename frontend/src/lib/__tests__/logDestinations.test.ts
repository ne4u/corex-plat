/// <reference types="vitest/globals" />
import { readFileSync } from 'fs'
import { join } from 'path'
import { DESTINATIONS, fieldsFor, isRequired, nameTaken, otherOptions, placeOf, problemOf, savedOptions, SECRET_MASK, startOptions } from '../logDestinations'

const schema = readFileSync(join(process.cwd(), '..', 'backend', 'app', 'schemas', 'vector.py'), 'utf-8')
const inBackend = (name: string): Record<string, string[]> =>
  JSON.parse(schema.match(new RegExp(`${name}: dict\\[str, list\\[str\\]\\] = (\\{.*?\\n\\})`, 's'))![1].replace(/,(\s*[\]}])/g, '$1'))
const keys = (type: string, which: (field: (typeof DESTINATIONS)[string]['fields'][number]) => boolean) => DESTINATIONS[type].fields.filter(which).map(({ key }) => key).sort()

describe('the fields of each destination', () => {
  const required = inBackend('REQUIRED_OPTIONS')
  const secrets = inBackend('SECRET_OPTIONS')

  it('are for the types of the backend', () => {
    expect(Object.keys(DESTINATIONS).sort()).toEqual(Object.keys(required).sort())
  })
  it.each(Object.keys(DESTINATIONS))('hide the secrets of %s, and ask for what it needs', (type) => {
    expect(keys(type, ({ kind }) => kind === 'secret')).toEqual([...secrets[type]].sort())
    expect(keys(type, (field) => !field.when && isRequired(field, {}))).toEqual([...required[type]].sort())
  })
  it('are only those that count', () => {
    const names = (options: object) => fieldsFor('http', { ...options }).map(({ key }) => key)
    expect(names({})).not.toContain('token')
    expect(names({ auth_strategy: 'bearer' })).toContain('token')
    expect(names({ auth_strategy: 'bearer' })).not.toContain('password')
  })
})

describe('what is saved', () => {
  it('is what was there if nothing was changed', () => {
    const options = {
      endpoints: ['https://a:9200', 'https://b:9200'], index_corex: 'mine-%Y', index_waf: 'other-%Y', auth_strategy: 'basic', user: 'u', password: SECRET_MASK, tls_verify_certificate: false,
      buffer_type: 'memory', buffer_max_events: 1000,
    }
    const start = startOptions({ type: 'elasticsearch', source: 'corex', options })
    expect(start).toMatchObject({ endpoints: 'https://a:9200, https://b:9200', index: 'mine-%Y' })
    // The field is for this source, so the older name of the same setting is gone. All others stay.
    const { index_corex, ...rest } = options
    expect(savedOptions('elasticsearch', start)).toEqual({ ...rest, index: index_corex })
    expect(otherOptions('elasticsearch', start).sort()).toEqual(['buffer_max_events', 'buffer_type', 'index_waf'])
  })
  it('leaves out what does not count any more', () => {
    expect(savedOptions('http', { uri: ' https://a ', auth_strategy: 'none', password: SECRET_MASK, user: 'u' })).toEqual({ uri: 'https://a', auth_strategy: 'none' })
  })
  it('has headers by name', () => {
    const headers = { 'X-A': '1', 'X-Url': 'https://a:1/b' }
    const start = startOptions({ type: 'http', source: 'waf', options: { uri: 'https://a', headers } })
    expect(start.headers).toBe('X-A: 1\nX-Url: https://a:1/b')
    expect(savedOptions('http', { ...start, headers: `${start.headers}\n\n` }).headers).toEqual(headers)
  })
  it('knows a check that was stored as a word', () => {
    expect(savedOptions('victorialogs', { endpoint: 'http://a', tls_verify_certificate: 'false' }).tls_verify_certificate).toBe(false)
  })
})

describe('what Vector would refuse', () => {
  const kindOf = (type: string, options: object, enabled = true) => {
    const found = problemOf(type, { ...options }, enabled)
    return found && `${found.kind} ${found.field.key}`
  }
  it.each([
    ['http', {}, 'missing uri'],
    ['http', { uri: 'logs.example.com' }, 'noUrl uri'],
    ['http', { uri: '${LOGS_URL}' }, null],
    ['http', { uri: 'https://a', auth_strategy: 'basic', user: 'u' }, 'missing password'],
    ['http', { uri: 'https://a', headers: 'X-A: 1\nno header' }, 'badHeader headers'],
    ['elasticsearch', { endpoints: 'https://a, b:9200' }, 'noUrl endpoints'],
    ['aws_s3', { bucket: 'b', region: 'r' }, null],
    ['aws_s3', { bucket: 'b', region: 'r', access_key_id: SECRET_MASK }, 'missing secret_access_key'],
    ['azure_logs_ingestion', { endpoint: 'https://a', dcr_immutable_id: 'd', stream_name: 's' }, 'missing tenant_id'],
    ['azure_logs_ingestion', { endpoint: 'https://a', dcr_immutable_id: 'd', stream_name: 's', azure_credential_kind: 'managed_identity' }, null],
  ])('%s with %o', (type, options, problem) => {
    expect(kindOf(type, options)).toBe(problem)
  })
  it('can still be missing while it is off', () => {
    expect(kindOf('http', {}, false)).toBeNull()
    expect(kindOf('http', { uri: 'nowhere' }, false)).toBe('noUrl uri')
  })
  it('is also the same name twice', () => {
    const others = [{ name: 'my logs', source: 'corex' }]
    expect(nameTaken({ name: 'my-logs', source: 'corex' }, others)).toBe(true)
    // The name in Vector ends with the source, but the names have to differ here.
    expect(nameTaken({ name: 'my-logs', source: 'waf' }, others)).toBe(false)
    expect(nameTaken({ name: 'my logs ', source: 'waf' }, others)).toBe(true)
  })
})

it.each([
  ['elasticsearch', { endpoints: ['https://a', 'https://b'] }, 'https://a, https://b'],
  ['aws_s3', { bucket: 'logs', endpoint: 'https://minio' }, 'logs'],
  ['datadog_logs', {}, 'datadoghq.com'],
  ['new_relic', { account_id: 7 }, '7'],
])('says where %s sends the logs', (type, options, place) => {
  expect(placeOf({ type, options })).toBe(place)
})
