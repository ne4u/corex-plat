import { describe, it, expect } from 'vitest'
import { tokenize, parseToGroups, serializeCondition, serializeGroups, fitsBuilder } from '../index'

describe('expression-parser', () => {
  describe('tokenize', () => {
    it('does not infinite loop on expressions with dots, numbers, and slashes', () => {
      const input = 'http.request.uri.path = "/wp-login.php"'
      const tokens = tokenize(input)
      expect(tokens).toEqual([
        { type: 'FIELD', value: 'http.request.uri.path', pos: 0 },
        { type: 'OPERATOR', value: '=', pos: 22 },
        { type: 'VALUE', value: '/wp-login.php', pos: 24 },
      ])
    })

    it('tokenizes status codes and comparison operators', () => {
      const input = 'http.response.status_code >= 400 and http.response.status_code <= 499'
      const tokens = tokenize(input)
      expect(tokens).toEqual([
        { type: 'FIELD', value: 'http.response.status_code', pos: 0 },
        { type: 'OPERATOR', value: '>=', pos: 26 },
        { type: 'VALUE', value: '400', pos: 29 },
        { type: 'AND', value: 'and', pos: 33 },
        { type: 'FIELD', value: 'http.response.status_code', pos: 37 },
        { type: 'OPERATOR', value: '<=', pos: 63 },
        { type: 'VALUE', value: '499', pos: 66 },
      ])
    })

    it('keeps the backslashes of a pattern', () => {
      const value = (input: string) => tokenize(input).find(t => t.type === 'VALUE')?.value
      expect(value(String.raw`http.request.uri.path ~ "^/v\d+/.*\.php$"`)).toBe(String.raw`^/v\d+/.*\.php$`)
      // As the builder writes it.
      expect(value(String.raw`http.request.uri.path ~ "^/v\\d+/a\"b"`)).toBe(String.raw`^/v\d+/a"b`)
    })

    it('tokenizes list references and `in` operator', () => {
      const input = 'ip.src in $network:blocklist'
      const tokens = tokenize(input)
      expect(tokens).toEqual([
        { type: 'FIELD', value: 'ip.src', pos: 0 },
        { type: 'OPERATOR', value: 'in', pos: 7 },
        { type: 'VALUE', value: '$network:blocklist', pos: 10 },
      ])
    })

    it('tokenizes bracketed fields and string values', () => {
      const input = 'http.request.headers["user-agent"] contains "bot"'
      const tokens = tokenize(input)
      expect(tokens).toEqual([
        { type: 'FIELD', value: 'http.request.headers["user-agent"]', pos: 0 },
        { type: 'OPERATOR', value: 'contains', pos: 35 },
        { type: 'VALUE', value: 'bot', pos: 44 },
      ])
    })

    it('handles unexpected characters safely without freezing', () => {
      const input = '??? @@@ !!! %%% ^^^'
      const tokens = tokenize(input)
      // Should not throw or loop infinitely
      expect(Array.isArray(tokens)).toBe(true)
    })
  })

  describe('parseToGroups', () => {
    it('parses a single condition expression', () => {
      const groups = parseToGroups('http.request.uri.path = "/wp-login.php"')
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'http.request.uri.path', op: '=', value: '/wp-login.php', negated: false },
          ],
        },
      ])
    })

    it('parses OR groups and AND conditions', () => {
      const expr = 'http.request.method = "POST" and http.request.uri.path = "/login" or http.request.uri.path = "/admin"'
      const groups = parseToGroups(expr)
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'http.request.method', op: '=', value: 'POST', negated: false },
            { field: 'http.request.uri.path', op: '=', value: '/login', negated: false },
          ],
        },
        {
          conditions: [
            { field: 'http.request.uri.path', op: '=', value: '/admin', negated: false },
          ],
        },
      ])
    })

    it('parses parenthesized DNF expressions', () => {
      const expr = '(http.request.method = "POST" and http.request.uri.path = "/login") or (http.request.uri.path = "/admin")'
      const groups = parseToGroups(expr)
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'http.request.method', op: '=', value: 'POST', negated: false },
            { field: 'http.request.uri.path', op: '=', value: '/login', negated: false },
          ],
        },
        {
          conditions: [
            { field: 'http.request.uri.path', op: '=', value: '/admin', negated: false },
          ],
        },
      ])
    })

    it('parses negated conditions', () => {
      const expr = 'not http.request.tls and ip.src in $network:blocklist'
      const groups = parseToGroups(expr)
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'http.request.tls', op: 'exists', value: '', negated: true },
            { field: 'ip.src', op: 'in', value: '$network:blocklist', negated: false },
          ],
        },
      ])
    })

    it('returns default condition row for empty input', () => {
      const groups = parseToGroups('')
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'http.request.uri.path', op: '=', value: '', negated: false },
          ],
        },
      ])
    })

    it('uses the provided default field', () => {
      const groups = parseToGroups('', 'mcp.method')
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'mcp.method', op: '=', value: '', negated: false },
          ],
        },
      ])
    })

    it('parses bare boolean literals', () => {
      const groups = parseToGroups('not true')
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'true', op: 'literal', value: '', negated: true },
          ],
        },
      ])
    })

    it('parses mcp-style qualified fields and word operators', () => {
      const groups = parseToGroups('mcp.identity = "grok-agent" and mcp.tool in ["corex-manager__create"]')
      expect(groups).toEqual([
        {
          conditions: [
            { field: 'mcp.identity', op: '=', value: 'grok-agent', negated: false },
            { field: 'mcp.tool', op: 'in', value: '["corex-manager__create"]', negated: false },
          ],
        },
      ])
    })
  })

  describe('serializeCondition and serializeGroups', () => {
    it('serializes string conditions with quotes', () => {
      const str = serializeCondition({
        field: 'http.request.uri.path',
        op: '=',
        value: '/wp-login.php',
        negated: false,
      })
      expect(str).toBe('http.request.uri.path = "/wp-login.php"')
    })

    it('serializes numeric conditions without quotes', () => {
      const str = serializeCondition({
        field: 'http.response.status_code',
        op: '>=',
        value: '400',
        negated: false,
      })
      expect(str).toBe('http.response.status_code >= 400')
    })

    it('serializes list references without quotes', () => {
      const str = serializeCondition({
        field: 'ip.src',
        op: 'in',
        value: '$network:bad_ips',
        negated: false,
      })
      expect(str).toBe('ip.src in $network:bad_ips')
    })

    it('serializes boolean conditions without quotes', () => {
      const str = serializeCondition({
        field: 'graphql.valid',
        op: '=',
        value: 'true',
        negated: false,
      })
      expect(str).toBe('graphql.valid = true')
    })

    it('serializes negated conditions', () => {
      const str = serializeCondition({
        field: 'http.request.tls',
        op: 'exists',
        value: '',
        negated: true,
      })
      expect(str).toBe('not http.request.tls exists')
    })

    it('serializes multiple DNF groups', () => {
      const groups = [
        {
          conditions: [
            { field: 'http.request.method', op: '=', value: 'POST', negated: false },
            { field: 'http.request.uri.path', op: '=', value: '/login', negated: false },
          ],
        },
        {
          conditions: [
            { field: 'http.request.uri.path', op: '=', value: '/admin', negated: false },
          ],
        },
      ]
      const serialized = serializeGroups(groups)
      expect(serialized).toBe('http.request.method = "POST" and http.request.uri.path = "/login" or http.request.uri.path = "/admin"')
    })
  })
})

describe('http.request.scheme', () => {
  it.each([
    ['http.request.scheme', 'http.request.scheme = "https"'],
    ['not http.request.scheme', 'not http.request.scheme = "https"'],
    ['(http.request.scheme) and http.host = "a"', 'http.request.scheme = "https" and http.host = "a"'],
    ['http.request.scheme = "http"', 'http.request.scheme = "http"'],
    ['http.request.scheme != "https"', 'http.request.scheme != "https"'],
    ['http.request.scheme exists', 'http.request.scheme exists'],
    ['http.request.scheme not exists', 'not http.request.scheme exists'],
    ['http.request.scheme not in ["https"]', 'not http.request.scheme in ["https"]'],
    ['http.request.tls', 'http.request.tls exists'],
  ])('is written as it is meant: %s', (text, written) => {
    expect(serializeGroups(parseToGroups(text))).toBe(written)
  })
})

describe('not behind the field', () => {
  it.each([
    ['http.user_agent not exists', 'not http.user_agent exists'],
    ['http.host = "a" and ip.src not in $network:office', 'http.host = "a" and not ip.src in $network:office'],
    ['not http.user_agent not exists', 'http.user_agent exists'],
  ])('is kept: %s', (text, written) => {
    expect(serializeGroups(parseToGroups(text))).toBe(written)
  })
})

describe('fitsBuilder', () => {
  it.each([
    '',
    'http.request.method = "HEAD"',
    'not http.request.method = "HEAD" and ip.src in ["10.0.0.1", "10.0.0.2"] or http.request.tls',
    'not http.request.scheme and http.host = "a"',
    'http.request.scheme not exists or ip.src not in ["10.0.0.1"]',
    '(http.request.method = "POST" and http.host = "a") or (http.host = "b")',
    '(http.request.method = "POST" or http.host = "a") or http.host = "b"',
    'http.request.headers["x-a"] exists and http.request.uri.path ~ "^/\\\\d{2}\\"$"',
  ])('shows %s', (text) => {
    expect(fitsBuilder(text)).toBe(true)
  })

  it.each([
    'http.request.method = "HEAD" and (http.host = "a" or http.host = "b")',
    '(http.host = "a" or http.host = "b") and http.request.method = "HEAD"',
    '((http.host = "a" or http.host = "b")) and http.request.method = "HEAD"',
    'not (http.host = "a" and http.request.method = "HEAD")',
    'not not http.host = "a"',
    'not ip.src not in ["10.0.0.1"]',
    '{ method HEAD }',
    '{ ssl_fc }',
  ])('leaves %s to the text editor', (text) => {
    expect(fitsBuilder(text)).toBe(false)
  })
})
