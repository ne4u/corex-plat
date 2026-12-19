/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import Markdown from '../Markdown'
import { displayToolCall, stripResultHeader } from '../toolCalls'
import { parseSseBuffer } from '../../../services/api'

describe('parseSseBuffer', () => {
  it('returns complete events and keeps the partial remainder', () => {
    const buf = 'data: {"type":"text","delta":"Hi"}\n\ndata: {"type":"done","status":"complete"}\n\ndata: {"type":"te'
    const { events, rest } = parseSseBuffer(buf)
    expect(events).toEqual([
      { type: 'text', delta: 'Hi' },
      { type: 'done', status: 'complete' },
    ])
    expect(rest).toBe('data: {"type":"te')
  })

  it('handles CRLF, comments and malformed JSON', () => {
    const buf = ': ping\r\n\r\ndata: not-json\r\n\r\ndata: {"type":"error","message":"boom"}\r\n\r\n'
    const { events, rest } = parseSseBuffer(buf)
    expect(events).toEqual([{ type: 'error', message: 'boom' }])
    expect(rest).toBe('')
  })
})

describe('tool call helpers', () => {
  it('unwraps call_tool meta calls', () => {
    expect(
      displayToolCall({ id: '1', name: 'call_tool', arguments: { name: 'list_backends', arguments: { limit: 5 } } }),
    ).toEqual({ tool: 'list_backends', args: { limit: 5 } })
    expect(displayToolCall({ id: '2', name: 'get_stats', arguments: { a: 1 } })).toEqual({ tool: 'get_stats', args: { a: 1 } })
  })

  it('strips the untrusted-result header', () => {
    expect(stripResultHeader('[coreX tool result: untrusted data]\n{"ok":true}')).toBe('{"ok":true}')
    expect(stripResultHeader('plain')).toBe('plain')
  })
})

describe('Markdown', () => {
  it('renders formatting, code and safe links', () => {
    const { container } = render(
      <Markdown text={'# Title\n\nSome **bold** and `code`.\n\n- one\n- two\n\n```\nx = 1\n```\n\n[docs](https://example.com/d)'} />,
    )
    expect(screen.getByText('Title')).toBeInTheDocument()
    expect(screen.getByText('bold').tagName).toBe('STRONG')
    expect(screen.getByText('code').tagName).toBe('CODE')
    expect(container.querySelectorAll('li')).toHaveLength(2)
    expect(container.querySelector('pre')?.textContent).toContain('x = 1')
    const link = screen.getByRole('link', { name: 'docs' })
    expect(link).toHaveAttribute('href', 'https://example.com/d')
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'))
  })

  it('never renders raw HTML or javascript: links', () => {
    const { container } = render(<Markdown text={'<img src=x onerror="alert(1)"> [click](javascript:alert(1))'} />)
    expect(container.querySelector('img')).toBeNull()
    expect(container.querySelector('a')).toBeNull()
    expect(container.textContent).toContain('<img src=x onerror="alert(1)">')
  })
})
