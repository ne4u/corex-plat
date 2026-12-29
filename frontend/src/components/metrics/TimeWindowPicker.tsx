import { FormEvent, useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CalendarClock, Undo2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { fromDatetimeLocalToUtc, resolveTimezone, toDatetimeLocalInTz } from '../../lib/dateTime'
import { fixedWindow, isFixed, resolveWindow, windowLength, type FixedWindow, type TimeWindow } from '../../lib/timeWindow'
import { cn } from '../../lib/utils'
import { Button, IconButton } from '../ui'

const PRESETS = [300, 900, 3600, 21600, 86400, 604800]

const chip = (on: boolean) => cn(
  'rounded border px-2 py-1 text-xs',
  on ? 'border-emerald-500/40 bg-emerald-500/20 text-emerald-400' : 'border-subtle bg-muted text-muted-foreground hover:bg-subtle',
)

function CustomForm({ value, chart, onApply }: { value: TimeWindow; chart: boolean; onApply: (window: FixedWindow) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { timezone } = useDateTime()
  const ids = useId()
  const [initial] = useState(() => resolveWindow(value))
  const [from, setFrom] = useState(() => toDatetimeLocalInTz(new Date(initial.from), timezone))
  const [to, setTo] = useState(() => toDatetimeLocalInTz(new Date(initial.to), timezone))
  const [invalid, setInvalid] = useState(false)
  const latest = toDatetimeLocalInTz(new Date(), timezone)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const start = fromDatetimeLocalToUtc(from, timezone).getTime()
    const end = fromDatetimeLocalToUtc(to, timezone).getTime()
    // An empty field is NaN, which is not less than anything.
    if (!(start < end && start < Date.now())) return setInvalid(true)
    onApply(fixedWindow(start, end))
  }

  return (
    <form onSubmit={submit} noValidate className="space-y-3">
      <div>
        <p className="text-sm font-semibold">{t('pages:metrics.window.title')}</p>
        <p className="text-xs text-muted-foreground">{resolveTimezone(timezone)}</p>
      </div>
      {([['from', from, setFrom], ['to', to, setTo]] as const).map(([name, time, set], i) => (
        <div key={name} className="space-y-1">
          <label htmlFor={`${ids}-${name}`} className="text-xs text-muted-foreground">{t(`pages:metrics.window.${name}`)}</label>
          <input
            id={`${ids}-${name}`}
            type="datetime-local"
            className="input w-full py-1"
            autoFocus={i === 0}
            max={latest}
            value={time}
            aria-invalid={invalid}
            onChange={(e) => {
              set(e.target.value)
              setInvalid(false)
            }}
          />
        </div>
      ))}
      {invalid && <p role="alert" className="text-xs text-red-400">{t('pages:metrics.window.invalid')}</p>}
      <Button type="submit" size="sm" className="w-full">{t('common:actions.apply')}</Button>
      {chart && <p className="text-xs text-muted-foreground">{t('pages:metrics.window.hint')}</p>}
    </form>
  )
}

interface Props {
  value: TimeWindow
  onPreset: (window: TimeWindow) => void
  onCustom: (window: FixedWindow) => void
  /** Back to the window before a custom one. */
  onBack?: () => void
  /** Whether the page has a chart to select a window in. */
  chart?: boolean
}

export default function TimeWindowPicker({ value, onPreset, onCustom, onBack, chart = true }: Props) {
  const { t } = useTranslation('pages')
  const { timezone, formatTimeCompact, formatDateTimeCompact } = useDateTime()
  const [open, setOpen] = useState(false)
  const customRef = useRef<HTMLDivElement>(null)
  const buttonRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!open) return
    const onMouseDown = (e: MouseEvent) => {
      if (!customRef.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', onMouseDown)
    return () => document.removeEventListener('mousedown', onMouseDown)
  }, [open])

  const close = () => {
    setOpen(false)
    buttonRef.current?.focus()
  }
  const day = (time: number) => toDatetimeLocalInTz(new Date(time), timezone).slice(0, 10)
  const label = isFixed(value)
    ? `${formatDateTimeCompact(value.from)} – ${(day(value.from) === day(value.to) ? formatTimeCompact : formatDateTimeCompact)(value.to)}`
    : t('metrics.window.custom')

  return (
    <div className="relative flex flex-wrap items-center gap-2">
      {PRESETS.map((seconds) => {
        const on = !isFixed(value) && value.seconds === seconds
        return (
          <button key={seconds} type="button" aria-pressed={on} onClick={() => onPreset({ seconds })} className={chip(on)}>
            {windowLength({ seconds })}
          </button>
        )
      })}
      <div ref={customRef} onKeyDown={(e) => { if (open && e.key === 'Escape') close() }}>
        <button
          ref={buttonRef}
          type="button"
          aria-haspopup="dialog"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
          className={cn(chip(isFixed(value)), 'flex items-center gap-1.5 tabular-nums')}
        >
          <CalendarClock className="h-3.5 w-3.5" aria-hidden="true" />
          {label}
        </button>
        {open && (
          <div
            role="dialog"
            aria-label={t('metrics.window.title')}
            className="absolute start-0 top-full z-30 mt-2 w-72 rounded-lg border border-border bg-card p-4 shadow-lg sm:end-0 sm:start-auto"
          >
            <CustomForm
              value={value}
              chart={chart}
              onApply={(window) => {
                close()
                onCustom(window)
              }}
            />
          </div>
        )}
      </div>
      {onBack && <IconButton icon={Undo2} size="sm" aria-label={t('metrics.window.back')} onClick={onBack} />}
    </div>
  )
}
