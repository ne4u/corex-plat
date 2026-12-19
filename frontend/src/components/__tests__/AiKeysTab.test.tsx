/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

const { api } = vi.hoisted(() => ({
  api: {
    status: vi.fn(),
    list: vi.fn(),
    upsert: vi.fn(),
    remove: vi.fn(),
    test: vi.fn(),
  },
}))

vi.mock('../../services/api', () => ({
  ai: {
    status: api.status,
    myCredentials: { list: api.list, upsert: api.upsert, remove: api.remove, test: api.test },
  },
  getErrorDetail: (_e: unknown, fallback: string) => fallback,
}))

import AiKeysTab from '../AiKeysTab'

const providers = [
  { id: 'openai', label: 'OpenAI', default_model: 'gpt-5' },
  { id: 'anthropic', label: 'Anthropic', default_model: 'claude-sonnet-4-5' },
  { id: 'google', label: 'Google Gemini', default_model: 'gemini-2.5-pro' },
  { id: 'xai', label: 'xAI Grok', default_model: 'grok-4' },
  { id: 'oneminai', label: '1min.ai', default_model: 'gpt-4o-mini' },
]

describe('AiKeysTab', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.status.mockResolvedValue({ data: { chat_enabled: true, allow_user_keys: true, providers } })
    api.list.mockResolvedValue({ data: [] })
    api.upsert.mockResolvedValue({ data: {} })
    api.remove.mockResolvedValue({ data: {} })
  })

  it('saves a personal key and notifies the chat drawer', async () => {
    const user = userEvent.setup()
    const changed = vi.fn()
    window.addEventListener('ai-settings-changed', changed)
    render(<AiKeysTab />)
    await user.selectOptions(await screen.findByLabelText('Provider'), 'anthropic')
    expect(screen.getByLabelText('Default model (optional)')).toHaveAttribute('placeholder', 'claude-sonnet-4-5')
    await user.type(screen.getByLabelText('API key'), '  sk-ant-secret  ')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(api.upsert).toHaveBeenCalledWith({ provider: 'anthropic', api_key: 'sk-ant-secret', default_model: null }),
    )
    expect(await screen.findByText('Key saved.')).toBeInTheDocument()
    expect(screen.getByLabelText('API key')).toHaveValue('')
    expect(changed).toHaveBeenCalled()
    window.removeEventListener('ai-settings-changed', changed)
  })

  it('offers xAI Grok with its default model', async () => {
    const user = userEvent.setup()
    render(<AiKeysTab />)
    await user.selectOptions(await screen.findByLabelText('Provider'), 'xai')
    expect(screen.getByRole('option', { name: 'xAI Grok' })).toBeInTheDocument()
    expect(screen.getByLabelText('Default model (optional)')).toHaveAttribute('placeholder', 'grok-4')
    await user.type(screen.getByLabelText('API key'), 'xai-secret')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(api.upsert).toHaveBeenCalledWith({ provider: 'xai', api_key: 'xai-secret', default_model: null }),
    )
  })

  it('lists masked keys and supports test and delete', async () => {
    api.list.mockResolvedValue({
      data: [{ id: 4, provider: 'openai', label: null, key_last4: 'abcd', default_model: null, enabled: true, last_used_at: null }],
    })
    api.test.mockResolvedValue({ data: { ok: true, detail: '12 models available' } })
    const user = userEvent.setup()
    render(<AiKeysTab />)
    expect(await screen.findByText(/••••abcd/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByText('Key works. 12 models available')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(api.remove).toHaveBeenCalledWith(4))
  })

  it('hides the form when personal keys are disabled', async () => {
    api.status.mockResolvedValue({ data: { chat_enabled: false, allow_user_keys: false, providers } })
    render(<AiKeysTab />)
    expect(await screen.findByText(/Personal AI keys are disabled/)).toBeInTheDocument()
    expect(screen.getByText(/currently disabled by an administrator/)).toBeInTheDocument()
    expect(screen.queryByLabelText('API key')).not.toBeInTheDocument()
  })
})
