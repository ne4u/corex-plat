import { describe, expect, it } from 'vitest'
import { byName, nameProblem, parseEntries } from '../securityLists'

describe('parseEntries', () => {
  it('splits at spaces, commas, semicolons and lines, and keeps each value once', () => {
    expect(parseEntries('network', '192.0.2.1, 192.0.2.2;192.0.2.3\r\n\n  192.0.2.1 2001:db8::/32').map((e) => e.value))
      .toEqual(['192.0.2.1', '192.0.2.2', '192.0.2.3', '2001:db8::/32'])
  })

  it('reads the text after # as the note of its line, before the note for all', () => {
    expect(parseEntries('asn', 'AS1 AS2 # hosting\nAS3\n# only a comment', ' all ')).toEqual([
      { value: 'AS1', note: 'hosting' }, { value: 'AS2', note: 'hosting' }, { value: 'AS3', note: 'all' },
    ])
    expect(parseEntries('network', '192.0.2.1')).toEqual([{ value: '192.0.2.1', note: null }])
  })

  it('leaves patterns alone, one per line', () => {
    expect(parseEntries('pattern', ' ^/a{1,3} b#c;d$ \n\n(?i)bot').map((e) => e.value)).toEqual(['^/a{1,3} b#c;d$', '(?i)bot'])
  })

  it('finds nothing in empty text', () => {
    expect(parseEntries('geo', ' , \n ')).toEqual([])
  })
})

describe('nameProblem', () => {
  it('refuses names that rules cannot use, and names that exist', () => {
    expect(nameProblem('', [])).toBe('missing')
    expect(nameProblem('my list', [])).toBe('characters')
    expect(nameProblem('größe', [])).toBe('characters')
    expect(nameProblem('bots', ['bots'])).toBe('taken')
    expect(nameProblem('corex_tor.exits-v4:a', ['bots'])).toBeNull()
  })
})

it('sorts names with numbers as people do', () => {
  expect(byName([{ name: 'b10' }, { name: 'b9' }, { name: 'A' }]).map((x) => x.name)).toEqual(['A', 'b9', 'b10'])
})
