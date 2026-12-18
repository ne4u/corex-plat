// Rule ids reserved for bundled CVE virtual-patch packs (backend/app/services/vpatch.py).
export const VPATCH_RULE_MIN = 9_800_000
export const VPATCH_RULE_MAX = 9_849_999

export function isVpatchRuleId(id: string | number | null | undefined): boolean {
  if (id === null || id === undefined) return false
  const n = Number(String(id).trim())
  return Number.isInteger(n) && n >= VPATCH_RULE_MIN && n <= VPATCH_RULE_MAX
}

export function cveFromText(text: string | null | undefined): string | null {
  const m = /CVE-\d{4}-\d{4,}/i.exec(text || '')
  return m ? m[0].toUpperCase() : null
}
