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

/** The page that is shown instead of this one everywhere: of several for a code, a listener takes the oldest. */
export function replacedBy(page: ResponsePage, pages: ResponsePage[]): ResponsePage | undefined {
  const mine = listenersOf(page)
  return pages.find((other) => {
    if (other.code !== page.code || other.id >= page.id) return false
    const theirs = listenersOf(other)
    return !theirs || (!!mine && mine.every((id) => theirs.includes(id)))
  })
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
