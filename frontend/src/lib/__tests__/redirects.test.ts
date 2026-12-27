/// <reference types="vitest/globals" />
import {
  belowRule, describeRedirect, describeRewrite, Match, nameFor, opensToAnyHost, pageParameters, readPath, readVisit,
  redirectLoops, sentCode, toPattern, tryRedirect, tryRewrite, unknownVariables,
} from '../redirects'

const visit = (path: string) => readVisit(path)!
const redirect = (type: string, source: string, target: string, preserve_query = true) => ({ type, source, target, preserve_query })
const goesTo = (rule: ReturnType<typeof redirect>, path: string) => tryRedirect(rule, visit(path))?.location
const below = (path: string, target: string) => {
  const rule = belowRule(path, target)
  return redirect('regex', rule.pattern, rule.target)
}

describe('simple rules', () => {
  it.each<[Match, string, string]>([
    ['below', '/old', 'https://new.test'], ['below', '/old', '/new'], ['below', '/', 'https://new.test/base?a=1#p'],
    ['below', '/a.b(c)', '/'], ['exact', '/old', '/new'], ['exact', '/a+b', 'https://new.test/?q=$args'],
    ['regex', '^/p/(\\d+)$', '/product/$1'], ['regex', 'old', '/new'],
  ])('%s %s to %s reads the same after it is saved', (match, path, target) => {
    const saved = toPattern({ match, path, target })
    const again = { match, path, target }
    expect(describeRedirect({ type: 'regex', source: saved.pattern, target: saved.target })).toEqual(again)
    expect(describeRewrite({ type: 'path', source_regex: saved.pattern, target: saved.target })).toEqual(again)
  })

  it('shows an expression as it is, if it is more than a path', () => {
    expect(describeRedirect({ type: 'regex', source: '^/old(.*)$', target: '/new$1' }).match).toBe('regex')
    expect(describeRedirect({ type: 'regex', source: '^/\\d$', target: '/new' }).match).toBe('regex')
    expect(describeRewrite({ type: 'query', source_regex: '^/old$', target: 'a=1' }).match).toBe('regex')
  })

  it('reads a path as it was meant', () => {
    expect(readPath(' old page ')).toEqual({ path: '/old page' })
    expect(readPath('/a%20b')).toEqual({ path: '/a b' })
    expect(readPath('')).toEqual({ error: 'pathMissing' })
    expect(readPath('https://shop.test/a')).toEqual({ error: 'pathOnly' })
    expect(readPath('/a?b=1')).toEqual({ error: 'pathNoQuery' })
  })
})

// The results are those of the gateway itself, with the configuration that the backend makes of these rules.
describe('trying a redirect', () => {
  it.each([
    [redirect('permanent', '/old', 'https://new.test/x?a=1#part'), '/old-archive?x=1', 'https://new.test/x?a=1&x=1#part'],
    [redirect('permanent', '/old', '/new', false), '/old?x=1', '/new'],
    [redirect('permanent', '/old', '/new'), '/OLD', undefined],
    [redirect('regex', '^/blog/(\\d{4})/(.*)$', 'https://b.test/$2?year=$1'), '/blog/2024/my-post?utm=1', 'https://b.test/my-post?year=2024&utm=1'],
    [redirect('regex', '^/blog/(\\d{4})/(.*)$', 'https://b.test/$2?year=$1'), '/blog/24/x', undefined],
    [redirect('regex', '(?i)^/old$', '/x'), '/OLD', '/x'],
    [below('/old', 'https://new.test'), '/old', 'https://new.test'],
    [below('/old', 'https://new.test'), '/old/a%20b?x=1&y=2', 'https://new.test/a%20b?x=1&y=2'],
    [below('/old', 'https://new.test'), '/old/a%3Fb%23c', 'https://new.test/a%3Fb%23c'],
    [below('/old', 'https://new.test'), '/old/a+b', 'https://new.test/a%2Bb'],
    [below('/old', 'https://new.test'), '/old/a&b;c=d,e', 'https://new.test/a&b;c=d,e'],
    [below('/old', 'https://new.test'), '/old-archive', undefined],
    [below('/old', '/'), '/old//evil.com', '/evil.com'],
    [below('/', 'https://new.test/base?a=1#p'), '/old/a', 'https://new.test/base/old/a?a=1#p'],
  ])('%o with %s', (rule, path, location) => {
    expect(goesTo(rule, path)).toBe(location)
  })

  it('does not guess what an expression means that JavaScript does not have', () => {
    expect(tryRedirect(redirect('regex', '^/a++$', '/x'), visit('/a'))).toBeNull()
    expect(tryRedirect(redirect('regex', '^/a(', '/x'), visit('/a'))).toBeNull()
  })

  it('finds a redirect that leads to itself', () => {
    expect(redirectLoops(redirect('permanent', '/docs', '/docs-new'))).toBe(true)
    expect(redirectLoops(redirect('permanent', '/', '/home'))).toBe(true)
    expect(redirectLoops(redirect('permanent', '/docs', '/new-docs'))).toBe(false)
    // Another host, or nobody knows which.
    expect(redirectLoops(redirect('permanent', '/docs', 'https://new.test/docs'))).toBe(false)
    expect(redirectLoops(below('/docs', '/docs-new'))).toBe(false)
    expect(redirectLoops(below('/docs', '/docs/new'))).toBe(true)
  })
})

describe('trying a rewrite', () => {
  const rewrite = (type: string, source_regex: string, target: string, host_match?: string) => ({ type, source_regex, target, host_match })
  const gets = (rule: ReturnType<typeof rewrite>, path: string) => tryRewrite(rule, visit(path))?.address
  const under = (path: string, target: string) => {
    const rule = belowRule(path, target)
    return rewrite('path', rule.pattern, rule.target)
  }

  it.each([
    [rewrite('path', 'old', '/x$uri'), '/a/old/b', '/x/a/old/b'],
    [rewrite('path', '^/p/(\\d+)$', '/product/\\1'), '/p/12', '/product/12'],
    [rewrite('path', '^/p/(\\d+)$', '/product?id=$1'), '/p/7?a=1&b=2', '/product?id=7&a=1&b=2'],
    [rewrite('path', '^/old/(.*)$', '/n/$1?'), '/old/a%20b?x=1&y=2', '/n/a%20b'],
    [rewrite('query', '^/search|^q=(\\w+)', 'find=$1'), '/search?q=shoes', '/search?find=shoes'],
    [rewrite('query', '^/search|^q=(\\w+)', 'find=$1'), '/p/12', undefined],
    [under('/old', '/'), '/old/a%3Fb%23c', '/a%3Fb%23c'],
    [under('/old', '/new'), '/old-archive', undefined],
  ])('%o with %s', (rule, path, address) => {
    expect(gets(rule, path)).toBe(address)
  })

  it('looks at the host only if one was entered', () => {
    const rule = rewrite('path', '^/a$', '/b', 'api.test')
    expect(gets(rule, '/a')).toBe('/b')
    expect(gets(rule, 'https://api.test/a')).toBe('/b')
    expect(gets(rule, 'https://www.test/a')).toBeUndefined()
  })
})

it('finds a redirect that a link can send to any host', () => {
  expect(opensToAnyHost('^/old(.*)$', 'https://shop.test$1')).toBe(true)
  expect(opensToAnyHost('^/go/(.*)$', 'https://$1')).toBe(true)
  expect(opensToAnyHost('^/old(.*)$', 'https://shop.test/$1')).toBe(false)
  expect(opensToAnyHost('^/(de|fr)$', 'https://$1.shop.test/')).toBe(false)
  const safe = belowRule('/old', 'https://shop.test')
  expect(opensToAnyHost(safe.pattern, safe.target)).toBe(false)
})

it('finds variables that may not exist', () => {
  expect(unknownVariables('https://$host$request_uri?$arg_a=${cookie_b}&$1', '')).toEqual([])
  expect(unknownVariables('/$rest/$path', '^/(?<rest>.*)$')).toEqual(['path'])
})

it('sends a temporary redirect for a status that is none', () => {
  expect([301, 303, 308, 200, 404].map(sentCode)).toEqual([301, 303, 308, 302, 302])
})

it('finds a name that is free', () => {
  expect(nameFor('/old/shop.html', false, [])).toBe('old-shop-html')
  expect(nameFor('^/blog/(\\d{4})$', true, ['blog'])).toBe('blog-2')
  expect(nameFor('/', false, [])).toBe('all-paths')
})

it('asks only for what the gateway does not fill in', () => {
  expect(pageParameters({ id: 1, code: 503, content_type: 'text/html', content: '{{message}} {{ until }} {{message}} {{client_ip}}' })).toEqual(['message', 'until'])
  expect(pageParameters()).toEqual([])
})
