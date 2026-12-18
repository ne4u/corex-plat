/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { LeakWatchTab } from '../ApiArmorLeakWatch'

const lw = vi.hoisted(() => ({
  settings: vi.fn(async () => ({
    data: {
      enabled: false,
      active: false,
      phrases: ['Traceback'],
      phrases_icase: false,
      detectors: ['jwt'],
      listener_ids: [],
      action: 'log',
      deny_status: 403,
      max_decoded: 262144,
      context_bytes: 0,
      available_detectors: ['aws_key', 'jwt'],
    },
  })),
  updateSettings: vi.fn(async (d: Record<string, unknown>) => ({
    data: { ...d, active: true, available_detectors: ['aws_key', 'jwt'] },
  })),
}))

vi.mock('../../services/api', () => ({
  leakWatch: lw,
  listeners: {
    list: vi.fn(async () => ({
      data: [
        { id: 3, name: 'web', address: '0.0.0.0', port: 443, mode: 'http' },
        { id: 4, name: 'passthrough', address: '0.0.0.0', port: 8443, mode: 'tcp' },
      ],
    })),
  },
}))

describe('LeakWatchTab', () => {
  it('loads settings and saves edits', async () => {
    const user = userEvent.setup()
    render(<LeakWatchTab />)

    const phrases = (await screen.findByLabelText(/^phrases \(one per line\)/i)) as HTMLTextAreaElement
    expect(phrases.value).toBe('Traceback')

    await user.click(screen.getByRole('checkbox', { name: /enable leak watch/i }))
    await user.type(phrases, '\nORA-00933')
    await user.click(screen.getByRole('checkbox', { name: 'aws_key' }))
    await user.click(screen.getByRole('button', { name: /save settings/i }))

    await waitFor(() => expect(lw.updateSettings).toHaveBeenCalled())
    const sent = lw.updateSettings.mock.calls[0][0] as Record<string, unknown>
    expect(sent.enabled).toBe(true)
    expect(sent.phrases).toEqual(['Traceback', 'ORA-00933'])
    expect(sent.detectors).toEqual(['jwt', 'aws_key'])
    expect(await screen.findByText(/settings saved/i)).toBeInTheDocument()
  })

  it('warns when context bytes could keep leaked values', async () => {
    const user = userEvent.setup()
    render(<LeakWatchTab />)
    const ctx = await screen.findByLabelText(/context bytes/i)
    await user.clear(ctx)
    await user.type(ctx, '16')
    expect(screen.getByText(/can include the leaked value/i)).toBeInTheDocument()
  })

  it('offers HTTP listeners only', async () => {
    render(<LeakWatchTab />)
    const picker = await screen.findByLabelText(/listeners in scope/i)
    await waitFor(() => expect(picker.querySelectorAll('option').length).toBe(1))
    expect(screen.getByRole('option', { name: /web/ })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: /passthrough/ })).not.toBeInTheDocument()
  })
})
