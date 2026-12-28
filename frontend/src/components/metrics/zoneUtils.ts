export interface ZoneSample {
  time: string
  /** Used, by the name of the table. Its prefix says what is counted: `agent:`
   * entries, `cache:` bytes and `slab:` memory pages. */
  stick_tables?: Record<string, number>
  /** The limit, in the same unit, of those that have one. Not in samples of older versions. */
  stick_table_sizes?: Record<string, number>
}

/** From here on, the Status tab warns too. */
const NEARLY_FULL = 80

/** nginx-recode takes all pages of its zone at the start, so it is always full. */
const RESERVED = new Set(['slab:recode_webp'])

/** The tables with this prefix that had something in them at any time. */
export function tablesInUse(prefix: string, samples: ZoneSample[]): string[] {
  const names = new Set<string>()
  for (const sample of samples) {
    for (const [name, used] of Object.entries(sample.stick_tables ?? {})) if (used > 0 && name.startsWith(prefix)) names.add(name)
  }
  return [...names].sort()
}

/** The memory zones that are nearly full in the last sample, the fullest first. */
export function nearlyFullZones(samples: ZoneSample[]): { name: string; percent: number }[] {
  const { stick_tables: used = {}, stick_table_sizes: sizes = {} } = samples[samples.length - 1] ?? {}
  return Object.keys(used)
    .filter((name) => name.startsWith('slab:') && sizes[name] && !RESERVED.has(name))
    .map((name) => ({ name: name.slice('slab:'.length), percent: Math.round((used[name] / sizes[name]) * 100) }))
    .filter((zone) => zone.percent >= NEARLY_FULL)
    .sort((a, b) => b.percent - a.percent || a.name.localeCompare(b.name))
}
