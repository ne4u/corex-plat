/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import ServicesTab from '../ServicesTab'

const settings = vi.hoisted(() => ({ get: vi.fn(), update: vi.fn(), getMaxmindLicenseKey: vi.fn(), updateMaxmindLicenseKey: vi.fn(), downloadGeoip: vi.fn(), getGeoipStatus: vi.fn() }))
const notify = vi.hoisted(() => vi.fn())
const getSystemHealth = vi.hoisted(() => vi.fn())
vi.mock('../../../services/api', () => ({ settings, getSystemHealth, getErrorDetail: (err: Error, fallback: string) => err.message || fallback }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify }) }))
vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v }) }))

beforeEach(() => {
  vi.clearAllMocks()
  settings.get.mockResolvedValue({ data: { value: '5' } })
  settings.update.mockResolvedValue({})
  settings.getMaxmindLicenseKey.mockResolvedValue({ data: { value: 'test-key' } })
  settings.updateMaxmindLicenseKey.mockResolvedValue({})
  settings.getGeoipStatus.mockResolvedValue({ data: { last_download: null, databases: [{ name: 'City', exists: false }] } })
  getSystemHealth.mockResolvedValue({ data: { proxy_engine_label: 'Angie', proxy_version: 'angie/1.12.6' } })
})
const downloadButton = () => screen.findByRole('button', { name: 'Download Now' })

it('shows the installed proxy and does not offer a switch', async () => {
  render(<ServicesTab />)
  expect(await screen.findByText('Angie · angie/1.12.6')).toBeInTheDocument()
  expect(screen.queryByRole('radio')).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /haproxy/i })).not.toBeInTheDocument()
})

it('says which database is missing and why a download failed', async () => {
  settings.downloadGeoip.mockResolvedValue({ data: { ok: false, results: [{ ok: false, error: 'invalid license' }, { ok: true }] } })
  render(<ServicesTab />)
  expect(await screen.findByText('City database')).toBeInTheDocument()
  expect(screen.getByText('Missing')).toBeInTheDocument()
  await userEvent.click(await downloadButton())
  await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: 'Download failed: invalid license' })))
})

it('downloads with the saved key only, and removes it when it is emptied', async () => {
  render(<ServicesTab />)
  const key = await screen.findByLabelText('License Key')
  await userEvent.clear(key)
  expect(await downloadButton()).toBeDisabled()
  expect(screen.getByText('Save the new key first.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(settings.updateMaxmindLicenseKey).toHaveBeenCalledWith({ value: null }))
  expect(settings.update).not.toHaveBeenCalled()
})
