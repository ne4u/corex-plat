export interface ResponsePage {
  id: number
  code: number
  content_type: string
  /** Of older versions, for one listener. */
  listener_id?: number | null
  listener_ids?: number[] | null
  content: string
}

/** The listeners that a page is for; null stands for all of them. */
export const listenersOf = ({ listener_ids, listener_id }: ResponsePage): number[] | null =>
  listener_ids?.length ? listener_ids : listener_id ? [listener_id] : null

/** The page that a listener shows for a code: one of its own rather than one for all listeners, and then the newest. */
export const pageFor = (listenerId: number, code: number, pages: ResponsePage[]): ResponsePage | undefined =>
  pages
    .filter((page) => page.code === code && (listenersOf(page)?.includes(listenerId) ?? true))
    .sort((a, b) => Number(!!listenersOf(b)) - Number(!!listenersOf(a)) || b.id - a.id)[0]

/** Whether only the policy agent shows pages for this status, for what it refuses: Angie takes no `error_page` for it
 * (_is_error_code in backend/app/services/angie.py). */
export const isOnlyForRefused = (code: number) => code < 300 || code === 499

export const STATUS_NAMES: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  408: 'Request Timeout',
  410: 'Gone',
  413: 'Content Too Large',
  414: 'URI Too Long',
  421: 'Misdirected Request',
  425: 'Too Early',
  429: 'Too Many Requests',
  431: 'Request Header Fields Too Large',
  451: 'Unavailable For Legal Reasons',
  500: 'Internal Server Error',
  501: 'Not Implemented',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
  504: 'Gateway Timeout',
}
export const statusLabel = (code: number) => (STATUS_NAMES[code] ? `${code} ${STATUS_NAMES[code]}` : String(code))

export const isHtml = (contentType: string) => contentType.toLowerCase().includes('html')
export function typeName(contentType: string) {
  if (isHtml(contentType)) return 'HTML'
  return /json|xml/i.exec(contentType)?.[0].toUpperCase() ?? contentType
}

type Named = Pick<ResponsePage, 'id' | 'code' | 'content_type'> & { content?: string }

/** What a page is about, in its own words: its title, its heading, or how its text starts. */
export function pageTitle({ content = '', content_type }: Named) {
  const tidy = (text?: string | null) => (text ?? '').replace(/\s+/g, ' ').trim()
  let text = tidy(content)
  if (isHtml(content_type)) {
    // Only read, so nothing in it is loaded or runs.
    const page = new DOMParser().parseFromString(content, 'text/html')
    page.querySelectorAll('script, style').forEach((one) => one.remove())
    text = tidy(page.title) || tidy(page.querySelector('h1, h2, h3')?.textContent) || tidy(page.body.textContent)
  }
  return text.length > 60 ? `${text.slice(0, 59).trimEnd()}…` : text
}

/** What to call each page. Pages have no name, so those that look the same are numbered. */
export function pageLabels(pages: Named[]): Map<number, string> {
  const seen = new Map<string, number>()
  return new Map([...pages].sort((a, b) => a.id - b.id).map((page) => {
    const label = [statusLabel(page.code), pageTitle(page)].filter(Boolean).join(' – ')
    const count = (seen.get(label) ?? 0) + 1
    seen.set(label, count)
    return [page.id, count > 1 ? `${label} (${count})` : label]
  }))
}

/** Names that can be used in a page as {{ name }}, with the key of their text. */
export const TEMPLATE_VARIABLES = {
  request_id: 'requestId',
  waf_unique_id: 'wafUniqueId',
  client_ip: 'clientIp',
  client_port: 'clientPort',
  frontend_ip: 'frontendIp',
  frontend_port: 'frontendPort',
  method: 'method',
  uri: 'uri',
  path: 'path',
  query: 'query',
  host: 'host',
  user_agent: 'userAgent',
  referer: 'referer',
  timeout: 'timeout',
  timestamp: 'timestamp',
  frontend_name: 'proxyNames',
  backend_name: 'proxyNames',
  rate_limit_window: 'rateLimitWindow',
  rate_limit_duration: 'rateLimitDuration',
}
