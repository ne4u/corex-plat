export const LIST_KINDS = ['network', 'asn', 'geo', 'ja4', 'pattern'] as const
export type ListKind = typeof LIST_KINDS[number]
/** The kinds that a feed can fill. */
export type FeedKind = 'network' | 'asn' | 'ja4'

export interface Entry {
  id: number
  value: string
  note?: string | null
}

export interface NewEntry {
  value: string
  note: string | null
}

export interface SecurityList {
  id: number
  name: string
  description?: string | null
  entry_count: number
  entries: Entry[]
  updated_at: string
}

export interface Feed {
  id: number
  name: string
  list_type: FeedKind
  url: string
  update_interval_hours: number
  description?: string | null
  enabled: boolean
  auto_apply: boolean
  target_list_id: number
  last_updated_at?: string | null
  last_error?: string | null
  last_entry_count?: number | null
  catalog_id?: string | null
  next_attempt_at?: string | null
  consecutive_failures?: number
}

export interface Country {
  code: string
  name: string
}

export type Lists = Record<ListKind, SecurityList[]>

/** How a rule names the list. */
export const listRef = (kind: ListKind, name: string) => `$${kind}:${name}`

// What the expressions of rules read as one name after "$network:".
const USABLE_NAME = /^[A-Za-z0-9_.:-]+$/

/** What is wrong with a new name for a list, as the last part of a translation key. */
export function nameProblem(name: string, taken: string[]): 'missing' | 'characters' | 'taken' | null {
  if (!name) return 'missing'
  if (!USABLE_NAME.test(name)) return 'characters'
  return taken.includes(name) ? 'taken' : null
}

/**
 * The entries in a typed or pasted text. Values are separated by spaces, commas or lines, and what follows a "#" is the
 * note for its line. Patterns can contain all of these, so there each line is one.
 */
export function parseEntries(kind: ListKind, text: string, note = ''): NewEntry[] {
  const found = new Map<string, NewEntry>()
  for (const line of text.split(/\r?\n/)) {
    const hash = kind === 'pattern' ? -1 : line.indexOf('#')
    const values = kind === 'pattern' ? [line.trim()] : (hash < 0 ? line : line.slice(0, hash)).split(/[\s,;]+/)
    const own = hash < 0 ? '' : line.slice(hash + 1).trim()
    for (const value of values) {
      if (value && !found.has(value)) found.set(value, { value, note: own || note.trim() || null })
    }
  }
  return [...found.values()]
}

/** The feed that fills a list. */
export const feedOf = (feeds: Feed[], kind: ListKind, list: SecurityList) =>
  feeds.find((feed) => feed.list_type === kind && feed.target_list_id === list.id)

export const byName = <T extends { name: string }>(items: T[]) =>
  [...items].sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }))
