import { settings } from '../services/api'

/** The stored values of some settings. Fails if one of them cannot be read, so that a form never shows a guess. */
export async function readSettings<Key extends string>(keys: readonly Key[]): Promise<Record<Key, string>> {
  const values = await Promise.all(keys.map(async (key) => [key, String((await settings.get(key)).data.value ?? '')] as const))
  return Object.fromEntries(values) as Record<Key, string>
}

export const isOn = (value: string | undefined) => ['true', '1', 'yes'].includes((value ?? '').toLowerCase())

/** Writes only what differs, one after the other: the server checks some against others. */
export async function writeSettings<Key extends string>(before: Record<Key, string>, after: Partial<Record<Key, string>>) {
  for (const [key, value] of Object.entries(after) as [Key, string][]) {
    if (value !== before[key]) await settings.update(key, { value })
  }
}
