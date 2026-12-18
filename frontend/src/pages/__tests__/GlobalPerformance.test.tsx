/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import GlobalPerformance from '../GlobalPerformance'
import { parseNextUpstream, serializeNextUpstream, validateTuningValue } from '../angieTuning'

const rows = vi.hoisted(() => ({ current: [] as { key: string; value: string | null }[] }))
const update = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => ({
  settings: {
    list: vi.fn(() => Promise.resolve({ data: rows.current })),
    update,
  },
  getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: true } })),
}))

async function renderLoaded() {
  render(<GlobalPerformance />)
  await waitFor(() => expect(screen.getByLabelText('Connect timeout')).not.toBeDisabled())
}

describe('GlobalPerformance', () => {
  beforeEach(() => {
    rows.current = []
    update.mockReset()
    update.mockResolvedValue({ data: {} })
  })

  it('shows backend defaults when nothing is stored', async () => {
    await renderLoaded()

    expect(screen.getByLabelText('Connect timeout')).toHaveValue('5s')
    expect(screen.getByLabelText('Read timeout')).toHaveValue('60s')
    expect(screen.getByLabelText('Listen backlog')).toHaveValue('4096')
    expect(screen.getByLabelText('Response buffers')).toHaveValue('8 16k')
    expect(screen.getByRole('checkbox', { name: 'http_502' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'error' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'non_idempotent' })).not.toBeChecked()
    expect(screen.getByRole('checkbox', { name: /quic_bpf/ })).not.toBeChecked()
  })

  it('shows stored values over defaults', async () => {
    rows.current = [
      { key: 'angie_proxy_connect_timeout', value: '2s' },
      { key: 'angie_quic_gso', value: 'true' },
      { key: 'angie_proxy_next_upstream', value: 'error timeout' },
    ]

    await renderLoaded()

    expect(screen.getByLabelText('Connect timeout')).toHaveValue('2s')
    expect(screen.getByRole('checkbox', { name: /quic_gso/ })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'http_502' })).not.toBeChecked()
  })

  it('keeps Save disabled until something changes, then saves only changed keys', async () => {
    const user = userEvent.setup()
    await renderLoaded()
    const save = screen.getByRole('button', { name: 'Save' })
    expect(save).toBeDisabled()

    const connect = screen.getByLabelText('Connect timeout')
    await user.clear(connect)
    await user.type(connect, '3s')
    await user.click(save)

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith('angie_proxy_connect_timeout', { value: '3s' })
    expect(await screen.findByText(/Apply the configuration/)).toBeInTheDocument()
  })

  it('writes the default back when a field with a default is cleared', async () => {
    rows.current = [{ key: 'angie_proxy_read_timeout', value: '120s' }]
    const user = userEvent.setup()
    await renderLoaded()

    await user.clear(screen.getByLabelText('Read timeout'))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(update).toHaveBeenCalledWith('angie_proxy_read_timeout', { value: '60s' }))
  })

  it('writes an empty string for optional fields without a default', async () => {
    rows.current = [{ key: 'angie_proxy_next_upstream_timeout', value: '10s' }]
    const user = userEvent.setup()
    await renderLoaded()

    await user.clear(screen.getByLabelText('Total retry time limit'))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(update).toHaveBeenCalledWith('angie_proxy_next_upstream_timeout', { value: '' }))
  })

  it('blocks saving invalid values and shows the reason', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    const connect = screen.getByLabelText('Connect timeout')
    await user.clear(connect)
    await user.type(connect, '5s; return 200')

    expect(screen.getByText('Enter a duration such as 500ms, 30s or 5m.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('serialises retry conditions in canonical order and warns on non_idempotent', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    await user.click(screen.getByRole('checkbox', { name: 'non_idempotent' }))
    await user.click(screen.getByRole('checkbox', { name: 'http_429' }))
    expect(screen.getByText(/can duplicate side effects/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() =>
      expect(update).toHaveBeenCalledWith('angie_proxy_next_upstream', {
        value: 'error timeout http_502 http_503 http_504 http_429 non_idempotent',
      }),
    )
  })

  it('saves opt-in toggles as true/false strings', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    await user.click(screen.getByRole('checkbox', { name: /aio threads/ }))
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(update).toHaveBeenCalledWith('angie_aio_threads', { value: 'true' }))
  })

  it('reset to defaults restores default values without saving', async () => {
    rows.current = [{ key: 'angie_proxy_connect_timeout', value: '2s' }]
    const user = userEvent.setup()
    await renderLoaded()

    await user.click(screen.getByRole('button', { name: 'Reset to defaults' }))

    expect(screen.getByLabelText('Connect timeout')).toHaveValue('5s')
    expect(update).not.toHaveBeenCalled()
  })

  it('surfaces the API error when saving fails', async () => {
    update.mockRejectedValue({ response: { data: { detail: 'nope' } } })
    const user = userEvent.setup()
    await renderLoaded()

    const connect = screen.getByLabelText('Connect timeout')
    await user.clear(connect)
    await user.type(connect, '9s')
    await user.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('nope')).toBeInTheDocument()
  })
})

describe('angieTuning helpers', () => {
  it('validates formats like the backend', () => {
    expect(validateTuningValue('duration', '30s')).toBeNull()
    expect(validateTuningValue('duration', '30 s')).toBe('invalidDuration')
    expect(validateTuningValue('size', '16k')).toBeNull()
    expect(validateTuningValue('size', '16kb')).toBe('invalidSize')
    expect(validateTuningValue('buffers', '8  16k')).toBeNull()
    expect(validateTuningValue('buffers', '8')).toBe('invalidBuffers')
    expect(validateTuningValue('int', '0')).toBe('invalidInt')
    expect(validateTuningValue('backlog', '0')).toBeNull()
    expect(validateTuningValue('backlog', '1048577')).toBe('invalidBacklog')
    expect(validateTuningValue('duration', '')).toBeNull()
  })

  it('round-trips next_upstream conditions and drops unknown tokens', () => {
    expect(parseNextUpstream('timeout bogus error')).toEqual(['error', 'timeout'])
    expect(serializeNextUpstream(['http_503', 'error'])).toBe('error http_503')
  })
})

describe('performance tab locale coverage', () => {
  const localesDir = join(process.cwd(), 'public', 'locales')

  const leafKeys = (node: unknown, prefix = ''): string[] =>
    node && typeof node === 'object'
      ? Object.entries(node as Record<string, unknown>).flatMap(([k, v]) => leafKeys(v, `${prefix}${k}.`))
      : [prefix.slice(0, -1)]

  const load = (lang: string) => JSON.parse(readFileSync(join(localesDir, lang, 'pages.json'), 'utf-8')).globalOptions

  it('every locale defines the same performance keys as English', () => {
    const en = load('en')
    const expected = [...leafKeys(en.performance), 'tabs.performance'].sort()
    for (const lang of readdirSync(localesDir)) {
      const go = load(lang)
      const actual = [...leafKeys(go.performance ?? {}), ...(go.tabs?.performance ? ['tabs.performance'] : [])].sort()
      expect(actual, lang).toEqual(expected)
    }
  })

  it('keeps the {{value}} placeholder in every translation', () => {
    for (const lang of readdirSync(localesDir)) {
      expect(load(lang).performance.defaultHint, lang).toContain('{{value}}')
    }
  })
})
