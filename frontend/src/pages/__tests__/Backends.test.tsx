/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Backends from '../Backends'

const mocks = vi.hoisted(() => ({
  list: vi.fn(),
  setHealthChecks: vi.fn(),
  addNotification: vi.fn(),
  notifyConfigChanged: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  backends: { list: mocks.list, setHealthChecks: mocks.setHealthChecks },
  fcgiApps: { list: () => Promise.resolve({ data: [] }) },
  certificates: { list: () => Promise.resolve({ data: [] }) },
  cache: { listConfigs: () => Promise.resolve({ data: [] }) },
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: mocks.addNotification }) }))
vi.mock('../../lib/configStatus', () => ({ notifyConfigChanged: mocks.notifyConfigChanged }))

const pool = (id: number, name: string, health_check_enabled: boolean) =>
  ({ id, name, mode: 'http', protocol: 'http', algorithm: 'roundrobin', health_check_enabled, servers: [] })

const turnOn = () => screen.getByRole('button', { name: 'Turn on health checks' })
const turnOff = () => screen.getByRole('button', { name: 'Turn off health checks' })
const box = (name: string) => screen.getByRole('checkbox', { name }) as HTMLInputElement

describe('health checks of several backends', () => {
  let confirm: ReturnType<typeof vi.spyOn>

  beforeEach(async () => {
    vi.clearAllMocks()
    mocks.list.mockResolvedValue({ data: [pool(1, 'api', true), pool(2, 'shop', true), pool(3, 'blog', false)] })
    mocks.setHealthChecks.mockResolvedValue({ data: { status: 'ok' } })
    confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    render(<MemoryRouter><Backends /></MemoryRouter>)
    await screen.findByRole('checkbox', { name: 'Select api' })
  })
  afterEach(() => confirm.mockRestore())

  it('shows which backends are checked', () => {
    expect(within(box('Select api').closest('tr')!).getByText('On')).toBeInTheDocument()
    expect(within(box('Select blog').closest('tr')!).getByText('Off')).toBeInTheDocument()
  })

  it('only offers what changes one of the selected backends', async () => {
    expect(turnOn()).toBeDisabled()
    expect(turnOff()).toBeDisabled()

    await userEvent.click(box('Select blog'))
    expect(turnOn()).toBeEnabled()
    expect(turnOff()).toBeDisabled()

    await userEvent.click(box('Select api'))
    expect(turnOff()).toBeEnabled()
    expect(box('Select all backends').indeterminate).toBe(true)
  })

  it('turns the checks of all selected backends off with one request', async () => {
    await userEvent.click(box('Select all backends'))
    expect(screen.getByText('Selected: 3')).toBeInTheDocument()
    await userEvent.click(turnOff())

    // The checks of `blog` are off already.
    expect(confirm.mock.calls[0][0]).toContain('api, shop?')
    expect(mocks.setHealthChecks.mock.calls).toEqual([[[1, 2], false]])
    expect(mocks.addNotification).toHaveBeenCalledWith(expect.objectContaining({ type: 'success', title: 'Health checks turned off' }))
    expect(mocks.notifyConfigChanged).toHaveBeenCalled()
    expect(mocks.list).toHaveBeenCalledTimes(2)
    expect((await screen.findByRole('checkbox', { name: 'Select api' }) as HTMLInputElement).checked).toBe(false)
  })

  it('changes nothing without a confirmation', async () => {
    confirm.mockReturnValue(false)
    await userEvent.click(box('Select api'))
    await userEvent.click(turnOff())

    expect(mocks.setHealthChecks).not.toHaveBeenCalled()
    expect(box('Select api').checked).toBe(true)
  })

  it('says why it failed and keeps the selection', async () => {
    mocks.setHealthChecks.mockRejectedValue({ response: { data: { detail: 'There is no backend with the ID 1.' } } })
    await userEvent.click(box('Select api'))
    await userEvent.click(turnOff())

    expect(mocks.addNotification).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: 'There is no backend with the ID 1.' }))
    expect(mocks.notifyConfigChanged).not.toHaveBeenCalled()
    expect(box('Select api').checked).toBe(true)
    expect(turnOff()).toBeEnabled()
  })
})

it('has the text for health checks in every language', () => {
  const dir = join(process.cwd(), 'public', 'locales')
  const load = (lng: string) => JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8')).backends
  const placeholders = (text: string) => text.match(/{{\w+}}/g)
  const want = load('en').healthChecks
  for (const lng of readdirSync(dir)) {
    const { healthChecks, tableHeaders } = load(lng)
    expect(Object.keys(healthChecks), lng).toEqual(Object.keys(want))
    for (const key of Object.keys(want)) expect(placeholders(healthChecks[key]), `${lng} ${key}`).toEqual(placeholders(want[key]))
    expect(tableHeaders.healthChecks, lng).toBeTruthy()
  }
})
