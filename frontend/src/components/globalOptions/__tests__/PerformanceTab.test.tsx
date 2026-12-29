/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { checkBufferGroup, parseNextUpstream, serializeNextUpstream, validateTuningValue } from '../../../lib/angieTuning'
import PerformanceTab from '../PerformanceTab'

const api = vi.hoisted(() => ({
  stored: {} as Record<string, string | null>,
  defaults: {} as Record<string, string>,
}))
const update = vi.hoisted(() => vi.fn())

vi.mock('../../../services/api', () => ({
  getErrorDetail: (err: { response?: { data?: { detail?: string } } }, fallback: string) => err.response?.data?.detail ?? fallback,
  settings: {
    angieTuning: vi.fn(() => Promise.resolve({ data: { stored: api.stored, defaults: api.defaults } })),
    updateAngieTuning: update,
  },
  getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: true } })),
}))

async function renderLoaded() {
  render(<PerformanceTab />)
  await screen.findByLabelText('Connect timeout')
}

const saveButton = () => screen.getByRole('button', { name: 'Save' })

describe('PerformanceTab', () => {
  beforeEach(() => {
    api.stored = {}
    api.defaults = {}
    update.mockReset()
    update.mockImplementation((values: Record<string, string | null>) => {
      for (const [k, v] of Object.entries(values)) api.stored[k] = v
      return Promise.resolve({ data: { stored: api.stored, defaults: api.defaults } })
    })
  })

  it('explains each setting below its field', async () => {
    await renderLoaded()
    expect(screen.getByText(/How long Angie waits to open a connection to the backend/)).toBeInTheDocument()
    expect(screen.getByText(/Conditions that send the request to another server/)).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: /quic_bpf/ })).toHaveAccessibleDescription(/Keeps all packets of a QUIC connection on one worker/)
  })

  it('shows built-in defaults when nothing is stored', async () => {
    await renderLoaded()

    expect(screen.getByLabelText('Connect timeout')).toHaveValue('5s')
    expect(screen.getByLabelText('Read timeout')).toHaveValue('60s')
    expect(screen.getByLabelText('Listen backlog')).toHaveValue('4096')
    expect(screen.getByLabelText('Response buffers')).toHaveValue('8 16k')
    expect(screen.getByLabelText('Busy buffers size')).toHaveValue('')
    expect(screen.getByRole('checkbox', { name: 'http_502' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'non_idempotent' })).not.toBeChecked()
    expect(screen.getByRole('checkbox', { name: /quic_bpf/ })).not.toBeChecked()
    expect(saveButton()).toBeDisabled()
  })

  it('shows the deployment default from the API, not the hard-coded one', async () => {
    api.defaults = { angie_listen_backlog: '8192', angie_worker_shutdown_timeout: '30s' }
    await renderLoaded()

    expect(screen.getByLabelText('Listen backlog')).toHaveValue('8192')
    expect(screen.getByText(/Default: 8192/)).toBeInTheDocument()
    expect(saveButton()).toBeDisabled()
  })

  it('reset clears a stored backlog override instead of writing a number', async () => {
    api.defaults = { angie_listen_backlog: '8192' }
    api.stored = { angie_listen_backlog: '1024' }
    const user = userEvent.setup()
    await renderLoaded()
    expect(screen.getByLabelText('Listen backlog')).toHaveValue('1024')

    await user.click(screen.getByRole('button', { name: 'Reset to defaults' }))
    expect(screen.getByLabelText('Listen backlog')).toHaveValue('8192')
    await user.click(saveButton())

    await waitFor(() => expect(update).toHaveBeenCalledWith({ angie_listen_backlog: null }))
  })

  it('shows stored values over defaults', async () => {
    api.stored = {
      angie_proxy_connect_timeout: '2s',
      angie_quic_gso: 'true',
      angie_proxy_next_upstream: 'error timeout',
    }
    await renderLoaded()

    expect(screen.getByLabelText('Connect timeout')).toHaveValue('2s')
    expect(screen.getByRole('checkbox', { name: /quic_gso/ })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'http_502' })).not.toBeChecked()
    expect(saveButton()).toBeDisabled()
  })

  it('saves only changed keys in one batch', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    const connect = screen.getByLabelText('Connect timeout')
    await user.clear(connect)
    await user.type(connect, '3s')
    await user.click(saveButton())

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith({ angie_proxy_connect_timeout: '3s' })
    expect(await screen.findByText(/Apply the configuration/)).toBeInTheDocument()
    expect(saveButton()).toBeDisabled()
  })

  it('clearing an overridden field removes the override', async () => {
    api.stored = { angie_proxy_read_timeout: '120s' }
    const user = userEvent.setup()
    await renderLoaded()

    await user.clear(screen.getByLabelText('Read timeout'))
    await user.click(saveButton())

    await waitFor(() => expect(update).toHaveBeenCalledWith({ angie_proxy_read_timeout: null }))
  })

  it('preserves an untouched explicit blank and explains it', async () => {
    api.stored = { angie_proxy_connect_timeout: '' }
    await renderLoaded()

    expect(screen.getByLabelText('Connect timeout')).toHaveValue('')
    expect(screen.getByText(/currently omitted/)).toBeInTheDocument()
    expect(saveButton()).toBeDisabled()
  })

  it('reset from an explicit blank to the default is saved as a change', async () => {
    api.stored = { angie_proxy_connect_timeout: '' }
    const user = userEvent.setup()
    await renderLoaded()

    await user.click(screen.getByRole('button', { name: 'Reset to defaults' }))
    expect(screen.getByLabelText('Connect timeout')).toHaveValue('5s')
    expect(saveButton()).toBeEnabled()
    await user.click(saveButton())

    await waitFor(() => expect(update).toHaveBeenCalledWith({ angie_proxy_connect_timeout: null }))
  })

  it('blocks saving invalid values and shows the reason', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    const connect = screen.getByLabelText('Connect timeout')
    await user.clear(connect)
    await user.type(connect, '5s; return 200')

    expect(screen.getByText('Enter a duration such as 500ms, 30s or 5m.')).toBeInTheDocument()
    await user.click(saveButton())
    expect(connect).toHaveFocus()
    expect(update).not.toHaveBeenCalled()
  })

  it('raising the header buffer alone stays valid because busy size is derived', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    const bs = screen.getByLabelText('Response header buffer size')
    await user.clear(bs)
    await user.type(bs, '64k')

    expect(screen.queryByText(/must be between/)).not.toBeInTheDocument()
    expect(saveButton()).toBeEnabled()
  })

  it('flags an incompatible busy buffer size before saving', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    const busy = screen.getByLabelText('Busy buffers size')
    await user.type(busy, '8k')

    expect(screen.getByText('Busy buffers size must be between 16k and 112k with these buffer settings.')).toBeInTheDocument()
    await user.click(saveButton())
    expect(update).not.toHaveBeenCalled()
  })

  it('flags response buffers too small for the header buffer', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    const bs = screen.getByLabelText('Response header buffer size')
    await user.clear(bs)
    await user.type(bs, '256k')

    expect(screen.getByText(/Response buffers are too small/)).toBeInTheDocument()
    await user.click(saveButton())
    expect(update).not.toHaveBeenCalled()
  })

  it('serialises retry conditions in canonical order and warns on non_idempotent', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    await user.click(screen.getByRole('checkbox', { name: 'non_idempotent' }))
    await user.click(screen.getByRole('checkbox', { name: 'http_429' }))
    expect(screen.getByText(/can duplicate side effects/)).toBeInTheDocument()
    await user.click(saveButton())

    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        angie_proxy_next_upstream: 'error timeout http_502 http_503 http_504 http_429 non_idempotent',
      }),
    )
  })

  it('saves opt-in toggles as true/false strings', async () => {
    const user = userEvent.setup()
    await renderLoaded()

    await user.click(screen.getByRole('checkbox', { name: /aio threads/ }))
    await user.click(saveButton())

    await waitFor(() => expect(update).toHaveBeenCalledWith({ angie_aio_threads: 'true' }))
  })

  it('surfaces the API error when saving fails', async () => {
    update.mockRejectedValue({ response: { data: { detail: 'nope' } } })
    const user = userEvent.setup()
    await renderLoaded()

    const connect = screen.getByLabelText('Connect timeout')
    await user.clear(connect)
    await user.type(connect, '9s')
    await user.click(saveButton())

    expect(await screen.findByText('nope')).toBeInTheDocument()
  })

  it('shows no field until the stored values are there, or a save would overwrite them', async () => {
    const { settings } = await import('../../../services/api')
    vi.mocked(settings.angieTuning).mockRejectedValueOnce(new Error('down'))
    render(<PerformanceTab />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load')
    expect(screen.queryByLabelText('Connect timeout')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByLabelText('Connect timeout')).toHaveValue('5s')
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
    expect(validateTuningValue('size', '0')).toBeNull()
    expect(validateTuningValue('nonzeroSize', '0k')).toBe('invalidSize')
    expect(validateTuningValue('nonzeroSize', '128k')).toBeNull()
    for (const workers of ['auto', '1', '1024']) expect(validateTuningValue('workers', workers)).toBeNull()
    for (const workers of ['0', '1025', 'many']) expect(validateTuningValue('workers', workers)).toBe('invalidWorkers')
  })

  it('round-trips next_upstream conditions and drops unknown tokens', () => {
    expect(parseNextUpstream('timeout bogus error')).toEqual(['error', 'timeout'])
    expect(serializeNextUpstream(['http_503', 'error'])).toBe('error http_503')
  })

  it('checks the proxy buffer group like Angie', () => {
    expect(checkBufferGroup('16k', '8 16k', null)).toBeNull()
    expect(checkBufferGroup('64k', '8 16k', null)).toBeNull()
    expect(checkBufferGroup('16k', '1 16k', null)?.error).toBe('bufferCount')
    expect(checkBufferGroup('256k', '8 16k', null)?.error).toBe('buffersTooSmall')
    expect(checkBufferGroup('64k', '8 16k', '32k')?.params).toEqual({ min: '64k', max: '112k' })
    expect(checkBufferGroup(null, null, null)).toBeNull()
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
