import type { WafData } from '../../lib/waf'
import { backends, listeners, waf, wafExceptions, wafRules } from '../../services/api'

/** What the WAF page and the exceptions made from events work with. */
export async function loadWafData(): Promise<WafData> {
  const [policies, exceptions, edges, pools, crs] = await Promise.all([
    wafRules.list(), wafExceptions.list(), listeners.list(), backends.list(),
    // The pages work without it.
    waf.crs.status().then(({ data }) => data, () => null),
  ])
  return { policies: policies.data, exceptions: exceptions.data, listeners: edges.data, backends: pools.data, crs }
}
