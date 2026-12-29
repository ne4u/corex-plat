/// <reference types="vitest/globals" />
import { pageFor, pageLabels, pageTitle, ResponsePage, typeName } from '../responsePages'

const page = (id: number, code: number, content: string, more: Partial<ResponsePage> = {}): ResponsePage => ({ id, code, content, content_type: 'text/html', ...more })

it('names a page after its title, its heading or its text', () => {
  expect(pageTitle(page(1, 403, '<title> Access\n denied </title><h1>No</h1>'))).toBe('Access denied')
  expect(pageTitle(page(1, 403, '<style>p{}</style><p>Intro</p><h2>No <b>entry</b></h2>'))).toBe('No entry')
  expect(pageTitle(page(1, 403, '<style>p{}</style><script>x()</script><p>Just text</p>'))).toBe('Just text')
  expect(pageTitle(page(1, 403, '<img src="x.png">'))).toBe('')
  expect(pageTitle(page(1, 429, '{"error":\n "slow down"}', { content_type: 'application/json' }))).toBe('{"error": "slow down"}')
  expect(pageTitle(page(1, 403, 'x'.repeat(100)))).toBe(`${'x'.repeat(59)}…`)
})

it('tells pages apart that look the same', () => {
  const labels = pageLabels([page(3, 403, 'No'), page(1, 403, 'No'), page(2, 418, '<img>')])
  expect([...labels]).toEqual([[1, '403 Forbidden – No'], [2, '418'], [3, '403 Forbidden – No (2)']])
})

it('knows which page a listener shows', () => {
  const pages = [page(1, 403, 'own', { listener_ids: [7] }), page(2, 403, 'old way', { listener_id: 8 }), page(3, 403, 'all'), page(4, 403, 'newest', { listener_ids: [] })]
  expect([7, 8, 9].map((id) => pageFor(id, 403, pages)?.id)).toEqual([1, 2, 4])
  expect(pageFor(7, 404, pages)).toBeUndefined()
})

it('says what kind of page it is', () => {
  expect(['text/html; charset=utf-8', 'application/problem+json', 'application/xml', 'text/plain'].map(typeName)).toEqual(['HTML', 'JSON', 'XML', 'text/plain'])
})
