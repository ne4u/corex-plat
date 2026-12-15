import { createContext, useContext } from 'react'
import {
  DEFAULT_DATE_FORMAT,
  DEFAULT_TIME_FORMAT,
  DEFAULT_TIMEZONE,
} from '../lib/dateTime'

export interface DateTimeContextType {
  /** date-fns date format string (e.g. 'yyyy-MM-dd'). */
  dateFormat: string
  /** date-fns time format string (e.g. 'HH:mm:ss'). */
  timeFormat: string
  /** Stored timezone: 'local', 'utc', or an IANA zone. */
  timezone: string
  setDateFormat: (fmt: string) => void
  setTimeFormat: (fmt: string) => void
  setTimezone: (tz: string) => void
  /** Format a full date+time (date format + ' ' + time format). */
  formatDateTime: (iso: string | number | Date) => string
  /** Format just the date portion. */
  formatDate: (iso: string | number | Date) => string
  /** Format just the time portion. */
  formatTime: (iso: string | number | Date) => string
  /** Compact time for chart axes (always 'HH:mm'). */
  formatTimeCompact: (iso: string | number | Date) => string
  /** Compact date+time for chart tooltips/labels (always 'MMM d HH:mm'). */
  formatDateTimeCompact: (iso: string | number | Date) => string
  /** Format a raw log timestamp (ISO, engine time_iso8601, etc.) in the user's tz. */
  formatLogTimestamp: (raw: string | undefined | null) => string
}

export const DateTimeContext = createContext<DateTimeContextType>({
  dateFormat: DEFAULT_DATE_FORMAT,
  timeFormat: DEFAULT_TIME_FORMAT,
  timezone: DEFAULT_TIMEZONE,
  setDateFormat: () => {},
  setTimeFormat: () => {},
  setTimezone: () => {},
  formatDateTime: () => '',
  formatDate: () => '',
  formatTime: () => '',
  formatTimeCompact: () => '',
  formatDateTimeCompact: () => '',
  formatLogTimestamp: () => '-',
})

export function useDateTime() {
  const ctx = useContext(DateTimeContext)
  if (!ctx) {
    throw new Error('useDateTime must be used within a DateTimeProvider')
  }
  return ctx
}
