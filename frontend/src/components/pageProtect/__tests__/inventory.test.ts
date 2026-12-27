/// <reference types="vitest/globals" />
import { splitAssetUrl } from '../inventory'

describe('splitAssetUrl', () => {
  it.each([
    ['https://a.com/x/y/app.js', false, { dir: '/x/y/', file: 'app.js' }],
    ['https://a.com/x/y/app.js', true, { dir: 'a.com/x/y/', file: 'app.js' }],
    ['https://a.com/app.js?v=1/2', false, { dir: '/', file: 'app.js?v=1/2' }],
    ['https://a.com/api/v3/', false, { dir: '/api/', file: 'v3/' }],
    ['https://a.com/', false, { dir: '', file: '/' }],
    ['https://a.com', false, { dir: '', file: 'a.com' }],
    ['https://a.com?x=1', true, { dir: 'a.com', file: '?x=1' }],
  ])('%s (host shown: %s)', (url, withHost, expected) => {
    expect(splitAssetUrl(url, withHost)).toEqual(expected)
  })

  it('keeps an unusual scheme visible even when the host is in the group header', () => {
    expect(splitAssetUrl('http://a.com/t.js', false)).toEqual({ dir: 'http://a.com/', file: 't.js' })
    expect(splitAssetUrl('wss://a.com/live', false)).toEqual({ dir: 'wss://a.com/', file: 'live' })
  })

  it('leaves anything that is not a host URL whole', () => {
    expect(splitAssetUrl('data:text/javascript;base64,YQ==', true)).toEqual({ dir: '', file: 'data:text/javascript;base64,YQ==' })
    expect(splitAssetUrl('inline', false)).toEqual({ dir: '', file: 'inline' })
  })
})
