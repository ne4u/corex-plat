import {
  AGES, ageName, Condition, conditionText, FieldName, FIELDS, HeaderBackend, hstsGroups, hstsValue, operators, readCondition, rowProblem, Row,
} from '../headers'

const row = (field: FieldName, operator: Row['operator'], value = '', name = ''): Row => ({ field, operator, value, name })
const all = (...rows: Row[]): Condition => ({ rows, any: false })
const any = (...rows: Row[]): Condition => ({ rows, any: true })

describe('conditions', () => {
  it.each<[Condition, string]>([
    [all(row('path', 'startsWith', '/admin')), 'http.request.uri.path starts_with "/admin"'],
    [
      all(row('host', 'oneOf', 'a.test, b.test'), row('method', 'isNot', 'GET')),
      'http.host in ["a.test", "b.test"] and http.request.method != "GET"',
    ],
    [
      any(row('status', 'atLeast', '500'), row('status', 'oneOf', '403, 404')),
      'http.response.status_code >= 500 or http.response.status_code in [403, 404]',
    ],
    [
      all(row('requestHeader', 'missing', '', 'X-Api-Key'), row('cookie', 'exists', '', 'sid')),
      'not http.request.headers["X-Api-Key"] exists and http.request.cookies["sid"] exists',
    ],
    [all(row('parameter', 'is', 'true', 'debug')), 'http.request.uri.query["debug"] = "true"'],
    [all(row('query', 'contains', 'a=1')), 'http.request.uri.query contains "a=1"'],
    [all(row('https', 'exists')), 'http.request.tls'],
    [all(row('https', 'missing')), 'not http.request.tls'],
    [all(row('address', 'notOneOf', '10.0.0.0/8, ::1')), 'not ip.src in ["10.0.0.0/8", "::1"]'],
    [all(row('contentType', 'contains', 'text/html')), 'http.response.headers["Content-Type"] contains "text/html"'],
    [all(row('responseHeader', 'is', '1', 'X-A')), 'http.response.headers["X-A"] = "1"'],
    [all(row('path', 'matches', '^/a\\.(b|c)"$')), 'http.request.uri.path ~ "^/a\\\\.(b|c)\\"$"'],
  ])('%# are the same as text and as rows', (condition, text) => {
    expect(conditionText(condition)).toBe(text)
    expect(readCondition(text)).toEqual(condition)
  })

  it('come back from every field with every operator', () => {
    for (const field of Object.keys(FIELDS) as FieldName[]) {
      const { type, named } = FIELDS[field] as { type: string; named?: boolean }
      const value = { status: '404', method: 'POST', address: '10.0.0.0/8', text: 'some (text) and "more" $1' }[type] ?? ''
      for (const operator of operators(field)) {
        const given = all(row(field, operator, ['exists', 'missing'].includes(operator) ? '' : value, named ? 'x-name' : ''))
        expect(readCondition(conditionText(given))).toEqual(given)
        expect(rowProblem(given.rows[0])).toBeNull()
      }
    }
  })

  it.each([
    '',
    'http.request.uri.path = "/a" and (http.host = "a" or http.host = "b")',
    'http.request.uri.path = "/a" and http.host = "a" or http.host = "b"',
    'ip.geoip.country = "US"',
    'ip.src in $network:office',
    'http.request.tls = true',
    'http.request.uri.path in ["/a,b"]',
    '{ path_beg /a }',
    'http.request.uri.path = ',
  ])('stay text if the rows cannot show them: %s', (text) => {
    expect(readCondition(text)).toBeNull()
  })

  it('miss a name or value', () => {
    expect(rowProblem(row('requestHeader', 'exists', '', ''))).toBe('name')
    expect(rowProblem(row('cookie', 'exists', '', 'a b'))).toBe('name')
    expect(rowProblem(row('path', 'is', ' '))).toBe('value')
    expect(rowProblem(row('host', 'oneOf', ' , '))).toBe('value')
    expect(rowProblem(row('status', 'oneOf', '404, 5xx'))).toBe('status')
  })
})

describe('HSTS', () => {
  const backend = (id: number, change: Partial<HeaderBackend> = {}): HeaderBackend => ({
    id, name: `b${id}`, protocol: 'http', hsts_enabled: true, hsts_max_age: AGES.year, hsts_include_subdomains: true, hsts_preload: false, ...change,
  })

  it('is one entry for each policy', () => {
    const groups = hstsGroups([
      backend(1, { hsts_enabled: false }), backend(2, { hsts_max_age: 86400, hsts_include_subdomains: false }),
      backend(3), backend(4), backend(5, { protocol: 'tcp' }), backend(6, { hsts_enabled: false, hsts_max_age: 5 }),
    ])
    expect(groups.map(({ policy, backends }) => [policy && hstsValue(policy), backends.map((b) => b.id)])).toEqual([
      ['max-age=31536000; includeSubDomains', [3, 4]],
      ['max-age=86400', [2]],
      [null, [1, 6]],
    ])
  })

  it('has names for common durations', () => {
    expect([86400, 31536000, 5].map(ageName)).toEqual(['day', 'year', null])
  })
})
