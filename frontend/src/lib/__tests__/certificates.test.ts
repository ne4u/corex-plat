/// <reference types="vitest/globals" />
import { Certificate, certificateExpiry, certificateNames, coveredByWildcard, sortCertificates, splitPem } from '../certificates'

const NOW = Date.UTC(2026, 11, 26, 12)
const inDays = (days: number) => new Date(NOW + days * 86_400_000).toISOString().replace('Z', '')
const cert = (fields: Partial<Certificate>): Certificate => ({ id: 1, name: 'a', provider: 'letsencrypt', ...fields })

describe('certificateExpiry', () => {
  // [days left, lifetime, renews itself, level]
  it.each([
    [89, 90, true, 'ok'],
    [25, 90, true, 'ok'], // The renewal is due since 5 days and has more tries.
    [19, 90, true, 'soon'],
    [25, 90, false, 'soon'],
    [31, 90, false, 'ok'],
    [6, 90, true, 'urgent'],
    [5, 6, true, 'ok'], // Short-lived: renewed 2 days before the end.
    [1, 6, true, 'soon'],
    [0.4, 6, true, 'urgent'],
  ])('%s days left of %s, renews: %s -> %s', (left, lifetime, renews, level) => {
    const expiry = certificateExpiry({ not_before: inDays(left - lifetime), not_after: inDays(left) }, renews, NOW)
    expect(expiry).toEqual({ days: Math.floor(left), level })
  })

  it('counts the days since an expired one', () => {
    expect(certificateExpiry({ not_after: inDays(-12.5) }, true, NOW)).toEqual({ days: 12, level: 'expired' })
    expect(certificateExpiry({ not_after: null }, true, NOW)).toBeNull()
  })
})

it('lists every name once and marks those that are not in the certificate yet', () => {
  const names = certificateNames(cert({
    subject_cn: 'Example.com', sans: 'example.com, www.example.com', domain: 'example.com', is_wildcard: true, extra_domains: 'www.example.com, new.example.com',
  }))
  expect(names).toEqual([
    { name: 'Example.com', issued: true },
    { name: 'www.example.com', issued: true },
    { name: '*.example.com', issued: false },
    { name: 'new.example.com', issued: false },
  ])
  expect(certificateNames(cert({ provider: 'custom', domain: 'my-ca', subject_cn: 'Corp Root' }))).toEqual([{ name: 'Corp Root', issued: true }])
})

it('puts what needs attention first', () => {
  const certs = [cert({ name: 'late', not_after: inDays(80) }), cert({ name: 'expired', not_after: inDays(-1) }), cert({ name: 'new' }), cert({ name: 'soon', not_after: inDays(3) })]
  expect(sortCertificates(certs).map((c) => c.name)).toEqual(['new', 'expired', 'soon', 'late'])
})

it('knows what a wildcard covers', () => {
  expect(coveredByWildcard('www.example.com', 'example.com')).toBe(true)
  expect(coveredByWildcard('a.b.example.com', 'example.com')).toBe(false)
  expect(coveredByWildcard('example.com', 'example.com')).toBe(false)
  expect(coveredByWildcard('www.other.com', 'example.com')).toBe(false)
})

it('takes a PEM text apart, whatever is around the parts', () => {
  const block = (label: string, body: string) => `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----`
  const text = `Bag Attributes\n${block('EC PARAMETERS', 'x')}\n${block('EC PRIVATE KEY', 'k')}\nsubject=a\r\n${block('CERTIFICATE', '1')}\n${block('CERTIFICATE', '2')}`
  expect(splitPem(text)).toEqual({ certificates: `${block('CERTIFICATE', '1')}\n${block('CERTIFICATE', '2')}`, key: block('EC PRIVATE KEY', 'k') })
  expect(splitPem('-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----')).toEqual({ certificates: '', key: '' })
})
