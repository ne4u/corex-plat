/// <reference types="vitest/globals" />
import { allowSource, sourceFor } from '../allowSource'

const CDN = 'https://cdn.example.com'

describe('sourceFor', () => {
  it.each([
    ['script-src', 'https://cdn.example.com/lib/a.js', CDN],
    ['connect-src', 'wss://live.example.com:8443/x', 'wss://live.example.com:8443'],
    ['img-src', 'data', 'data:'],
    ['worker-src', 'blob', 'blob:'],
    // These would let anybody run code.
    ['script-src', 'data', null],
    ['script-src-elem', 'blob', null],
    ['script-src', 'inline', null],
    ['script-src', 'eval', null],
    ['frame-ancestors', 'https://other.example.com/', null],
    ['script-src', '', null],
    // Of a kind the browser did not name: default-src would allow it for every kind.
    ['default-src', 'https://cdn.example.com/lib/a.js', null],
  ])('%s %s', (directive, blocked, expected) => {
    expect(sourceFor(directive, blocked)).toBe(expected)
  })
})

describe('allowSource', () => {
  it('adds to the directive that applies, not to a more specific new one', () => {
    const d = { 'default-src': ["'self'"], 'script-src': ["'self'"] }
    expect(allowSource(d, 'script-src-elem', CDN)).toMatchObject({
      kind: 'change', directive: 'script-src', before: ["'self'"], after: ["'self'", CDN],
      directives: { 'default-src': ["'self'"], 'script-src': ["'self'", CDN] },
    })
    expect(d['script-src']).toEqual(["'self'"])
  })

  it('uses the specific directive where the policy has one', () => {
    const r = allowSource({ 'script-src': ["'self'"], 'script-src-elem': ["'none'"] }, 'script-src-elem', CDN)
    expect(r).toMatchObject({ directive: 'script-src-elem', after: [CDN] })
  })

  it('never widens the fallback, which would allow the host for everything else too', () => {
    const r = allowSource({ 'default-src': ["'self'", 'https://a.example'] }, 'img-src', CDN)
    expect(r).toMatchObject({
      kind: 'change', directive: 'img-src', before: null,
      directives: { 'default-src': ["'self'", 'https://a.example'], 'img-src': ["'self'", 'https://a.example', CDN] },
    })
    // A worker falls back to script-src before default-src.
    expect(allowSource({ 'default-src': ['*'], 'script-src': ["'self'"] }, 'worker-src', CDN))
      .toMatchObject({ directive: 'worker-src', after: ["'self'", CDN] })
  })

  it.each([
    [{ 'img-src': [CDN] }, 'already'],
    [{ 'img-src': ['cdn.example.com'] }, 'already'],
    [{ 'img-src': ['https://*.example.com'] }, 'already'],
    [{ 'img-src': ['https:'] }, 'already'],
    [{ 'img-src': ['*'] }, 'already'],
    [{ 'img-src': ['https://example.com'] }, 'change'],
    [{ 'img-src': ['https://*.cdn.example.com'] }, 'change'],
    [{ 'img-src': ['https://cdn.example.com/only/this/'] }, 'change'],
    [{ 'img-src': ["'self'", 'data:'] }, 'change'],
    [{ 'script-src': ["'self'"] }, 'unrestricted'],
    [{}, 'unrestricted'],
  ])('%j → %s', (directives, kind) => {
    expect(allowSource(directives, 'img-src', CDN).kind).toBe(kind)
  })

  it('knows that a wildcard does not cover data: and that form-action has no fallback', () => {
    expect(allowSource({ 'img-src': ['*'] }, 'img-src', 'data:').kind).toBe('change')
    expect(allowSource({ 'default-src': ["'self'"] }, 'form-action', CDN).kind).toBe('unrestricted')
  })

  it('does not pretend that an address helps with strict-dynamic', () => {
    expect(allowSource({ 'script-src': ["'nonce-x'", "'strict-dynamic'"] }, 'script-src-elem', CDN).kind).toBe('strictDynamic')
  })
})
