/// <reference types="vitest/globals" />
import { CIPHER_BASELINES, CipherSuite, DEFAULT_SUITE, rateSuite, readCiphers, suiteOf, tlsVersions } from '../ciphers'

const rate = (change: Partial<CipherSuite>) => {
  const { level, problems } = rateSuite({ ...DEFAULT_SUITE, ...change })
  return [level, ...problems.map(({ problem, count }) => (count ? `${problem} ${count}` : problem))]
}

it('rates a suite by what the proxy really offers', () => {
  for (const baseline of ['modern', 'fips', 'fedramp'] as const) expect(rate({ baseline, ciphers: CIPHER_BASELINES[baseline] })).toEqual(['strong'])
  expect(rate({ ciphers: CIPHER_BASELINES.pci })).toEqual(['older', 'noForwardSecrecy 2'])
  expect(rate({ ciphers: 'ECDHE-RSA-AES128-SHA:DES-CBC3-SHA' })).toEqual(['weak', 'broken 1', 'cbc 1'])
  expect(rate({ min_tls_version: 'TLSv1.1' })).toEqual(['weak', 'oldTls'])
  expect(rate({ ciphers: 'HIGH:!aNULL' })).toEqual(['unknown', 'expression'])
  expect(rate({ ciphers: 'DHE-RSA-AES128-GCM-SHA256' })).toEqual(['weak', 'nothingSupported'])
  // An empty list stands for that of the baseline, and TLS 1.3 needs none.
  expect(rate({ baseline: 'pci', ciphers: null })).toEqual(['older', 'noForwardSecrecy 2'])
  expect(rate({ ciphers: 'DES-CBC3-SHA', min_tls_version: 'TLSv1.3' })).toEqual(['strong'])
})

it('tells the names that the proxy ignores from words that stand for several ciphers', () => {
  expect(readCiphers('AES128-SHA:DHE-RSA-AES128-GCM-SHA256')).toEqual({ expression: false, supported: ['AES128-SHA'], ignored: ['DHE-RSA-AES128-GCM-SHA256'] })
  for (const list of ['DEFAULT', 'AES128-SHA:!aNULL', 'ECDHE+AESGCM', '-AES128-SHA', '']) expect(readCiphers(list).expression).toBe(true)
})

it('knows the versions of TLS, also as they were written before', () => {
  expect(['TLSv1', 'TLSv1.0', 'TLSv1.2', 'TLSv1.3', ''].map((min_tls_version) => tlsVersions({ min_tls_version })))
    .toEqual(['TLS 1.0 – 1.3', 'TLS 1.0 – 1.3', 'TLS 1.2 – 1.3', 'TLS 1.3', 'TLS 1.2 – 1.3'])
})

it('finds the suite of a listener by its id, or by its name in older listeners', () => {
  const bank = { id: 4, name: 'bank' } as CipherSuite
  expect(suiteOf({ name: 'a', cipher_suite_id: 4 }, [bank])).toBe(bank)
  expect(suiteOf({ name: 'b', options: { cipher_suite: 'bank' } }, [bank])).toBe(bank)
  expect(suiteOf({ name: 'c', cipher_suite_id: 5, options: { cipher_suite: 'bank' } }, [bank])).toBeUndefined()
  expect(suiteOf({ name: 'd' }, [bank])).toBeUndefined()
})
