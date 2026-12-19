import React from 'react'

// Minimal markdown renderer for assistant replies. Builds React elements
// (never raw HTML) so model output cannot inject markup.

function renderInline(text: string, keyPrefix: string): React.ReactNode[] {
  const out: React.ReactNode[] = []
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\((https?:\/\/[^\s)]+)\))/g
  let last = 0
  let m: RegExpExecArray | null
  let i = 0
  while ((m = pattern.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index))
    const token = m[0]
    const key = `${keyPrefix}-${i++}`
    if (token.startsWith('`')) {
      out.push(<code key={key} className="rounded bg-muted px-1 py-0.5 text-[0.85em] font-mono">{token.slice(1, -1)}</code>)
    } else if (token.startsWith('**')) {
      out.push(<strong key={key}>{token.slice(2, -2)}</strong>)
    } else {
      const label = token.slice(1, token.indexOf(']'))
      out.push(
        <a key={key} href={m[2]} target="_blank" rel="noopener noreferrer" className="text-primary underline">
          {label}
        </a>,
      )
    }
    last = m.index + token.length
  }
  if (last < text.length) out.push(text.slice(last))
  return out
}

export default function Markdown({ text }: { text: string }) {
  const lines = (text || '').replace(/\r\n/g, '\n').split('\n')
  const blocks: React.ReactNode[] = []
  let i = 0
  let key = 0
  while (i < lines.length) {
    const line = lines[i]
    if (line.startsWith('```')) {
      const body: string[] = []
      i++
      while (i < lines.length && !lines[i].startsWith('```')) body.push(lines[i++])
      i++
      blocks.push(
        <pre key={key++} className="my-2 overflow-x-auto rounded bg-muted p-2 text-xs font-mono whitespace-pre">
          {body.join('\n')}
        </pre>,
      )
      continue
    }
    const heading = /^(#{1,4})\s+(.*)$/.exec(line)
    if (heading) {
      blocks.push(
        <p key={key} className="mt-2 font-semibold">{renderInline(heading[2], `h${key}`)}</p>,
      )
      key++
      i++
      continue
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const ordered = /^\s*\d+\./.test(line)
      const items: string[] = []
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*([-*]|\d+\.)\s+/, ''))
        i++
      }
      const ListTag = ordered ? 'ol' : 'ul'
      blocks.push(
        <ListTag key={key} className={`my-1 ps-5 ${ordered ? 'list-decimal' : 'list-disc'} space-y-0.5`}>
          {items.map((it, idx) => <li key={idx}>{renderInline(it, `l${key}-${idx}`)}</li>)}
        </ListTag>,
      )
      key++
      continue
    }
    if (!line.trim()) {
      i++
      continue
    }
    const para: string[] = []
    while (
      i < lines.length &&
      lines[i].trim() &&
      !lines[i].startsWith('```') &&
      !/^(#{1,4})\s+/.test(lines[i]) &&
      !/^\s*([-*]|\d+\.)\s+/.test(lines[i])
    ) {
      para.push(lines[i++])
    }
    blocks.push(
      <p key={key} className="my-1 whitespace-pre-wrap">{renderInline(para.join('\n'), `p${key}`)}</p>,
    )
    key++
  }
  return <div className="text-sm leading-relaxed break-words">{blocks}</div>
}
