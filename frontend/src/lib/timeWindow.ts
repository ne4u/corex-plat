import { parseAsUtcDate } from './dateTime'

/** The time up to now. It moves on, so its data is loaded again and again. */
export interface LiveWindow {
  seconds: number
}
/** A piece of the past, in milliseconds since 1970. */
export interface FixedWindow {
  from: number
  to: number
}
export type TimeWindow = LiveWindow | FixedWindow

/** Two samples of the metrics, so that there is a line to see. */
const SHORTEST = 60_000
const REFRESH = 30_000

export const isFixed = (w: TimeWindow): w is FixedWindow => 'from' in w

export const windowSeconds = (w: TimeWindow) => (isFixed(w) ? (w.to - w.from) / 1000 : w.seconds)

export function resolveWindow(w: TimeWindow, now = Date.now()): FixedWindow {
  return isFixed(w) ? w : { from: now - w.seconds * 1000, to: now }
}

/** For the API. */
export function windowParams(w: TimeWindow): { from: string; to: string } {
  const { from, to } = resolveWindow(w)
  return { from: new Date(from).toISOString(), to: new Date(to).toISOString() }
}

/** How long a window is, such as "5m" or "1d 6h". */
export function windowLength(w: TimeWindow): string {
  const minutes = Math.max(1, Math.round(windowSeconds(w) / 60))
  return [
    [Math.floor(minutes / 1440), 'd'],
    [Math.floor(minutes / 60) % 24, 'h'],
    [minutes % 60, 'm'],
  ].filter(([n]) => n).slice(0, 2).map(([n, unit]) => `${n}${unit}`).join(' ')
}

/** Not later than now. What is too short gets longer on both sides. */
export function fixedWindow(from: number, to: number, now = Date.now()): FixedWindow {
  const end = Math.min(to, now)
  if (end - from >= SHORTEST) return { from, to: end }
  const later = Math.min((from + end + SHORTEST) / 2, now)
  return { from: later - SHORTEST, to: later }
}

/** From one point of a chart to another, both included. None if it is the same point. */
export function windowBetween(times: string[], a: string, b: string, now = Date.now()): FixedWindow | null {
  if (a === b) return null
  const ms = (time: string) => parseAsUtcDate(time).getTime()
  // A point is the start of the time it stands for.
  const step = Math.min(...times.slice(1).map((time, i) => ms(time) - ms(times[i])))
  const last = Math.max(ms(a), ms(b)) + (Number.isFinite(step) ? step : 0)
  return fixedWindow(Math.min(ms(a), ms(b)), last, now)
}

/** Load now, and for a window that moves on also from time to time. Returns how to stop. */
export function keepLoading(w: TimeWindow, load: () => void): () => void {
  load()
  if (isFixed(w)) return () => {}
  const id = setInterval(load, REFRESH)
  return () => clearInterval(id)
}
