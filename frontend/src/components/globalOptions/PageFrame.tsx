import { isHtml } from '../../lib/responsePages'

interface Props {
  title: string
  content: string
  contentType: string
  className?: string
}

/** A response page as visitors see it. */
export default function PageFrame({ title, content, contentType, className = '' }: Props) {
  if (!isHtml(contentType)) return <pre dir="ltr" className={`overflow-auto rounded-lg bg-background p-4 text-start text-xs ${className}`}>{content}</pre>
  // The sandbox gives the page an origin of its own, so that a script in it cannot reach the session of the manager.
  return <iframe title={title} sandbox="allow-scripts" srcDoc={content} className={`w-full rounded-lg border border-border bg-white ${className}`} />
}

/** The page in small. Scripts do not run in it. */
export function PageThumbnail({ content, contentType }: Pick<Props, 'content' | 'contentType'>) {
  return (
    <div aria-hidden="true" className="pointer-events-none relative aspect-video select-none overflow-hidden">
      {isHtml(contentType)
        ? <iframe title="" tabIndex={-1} loading="lazy" sandbox="" srcDoc={content} className="absolute left-0 top-0 h-[250%] w-[250%] origin-top-left scale-[0.4] border-0 bg-white" />
        : <pre dir="ltr" className="h-full whitespace-pre-wrap bg-background p-4 text-start text-xs text-muted-foreground [overflow-wrap:anywhere]">{content}</pre>}
    </div>
  )
}
