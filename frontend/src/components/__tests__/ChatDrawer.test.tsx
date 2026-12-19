/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import type { ChatEvent, ChatTurnRequest } from '../../services/api'

const { status, streamChat } = vi.hoisted(() => ({
  status: vi.fn(),
  streamChat: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  ai: {
    status,
    models: vi.fn(() => Promise.resolve({ data: { models: ['gpt-5', 'gpt-5-mini'] } })),
  },
  streamChat,
}))

import ChatDrawer from '../ChatDrawer'
import { clearAiChatStorage } from '../../services/aiChatStorage'

const enabled = {
  chat_enabled: true,
  available: true,
  provider: 'openai',
  model: 'gpt-5',
  scope: 'org',
  can_write: true,
  user: 'alice',
}

function scripted(events: ChatEvent[]) {
  return async (_body: ChatTurnRequest, onEvent: (ev: ChatEvent) => void) => {
    events.forEach(onEvent)
  }
}

async function openAndSend(text: string) {
  const user = userEvent.setup()
  render(<ChatDrawer />)
  await user.click(await screen.findByRole('button', { name: 'Open AI assistant' }))
  await user.type(screen.getByPlaceholderText(/Ask the assistant/), text)
  await user.click(screen.getByRole('button', { name: 'Send' }))
  return user
}

describe('ChatDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    sessionStorage.clear()
    localStorage.clear()
    status.mockResolvedValue({ data: enabled })
  })

  it('is hidden when chat is disabled or no key is available', async () => {
    status.mockResolvedValue({ data: { ...enabled, available: false } })
    const { container } = render(<ChatDrawer />)
    await waitFor(() => expect(status).toHaveBeenCalled())
    expect(container).toBeEmptyDOMElement()
  })

  it('streams an answer with a tool call card', async () => {
    streamChat.mockImplementation(
      scripted([
        { type: 'tool_call', id: 'c1', tool: 'list_backends', arguments: {} },
        {
          type: 'message',
          message: { role: 'assistant', content: '', tool_calls: [{ id: 'c1', name: 'list_backends', arguments: {} }] },
        },
        { type: 'message', message: { role: 'tool', content: '[coreX tool result: x]\n[]', tool_call_id: 'c1' } },
        { type: 'text', delta: 'You have ' },
        { type: 'text', delta: 'no backends.' },
        { type: 'message', message: { role: 'assistant', content: 'You have **no** backends.' } },
        { type: 'done', status: 'complete' },
      ]),
    )
    await openAndSend('list my backends')
    expect(await screen.findByText('no')).toBeInTheDocument()
    expect(screen.getByText('list my backends')).toBeInTheDocument()
    expect(screen.getByText('list_backends')).toBeInTheDocument()
    expect(screen.getByText('done')).toBeInTheDocument()
    const body = streamChat.mock.calls[0][0] as ChatTurnRequest
    expect(body.messages).toEqual([{ role: 'user', content: 'list my backends' }])
    expect(body.confirmation).toBeNull()
    expect(JSON.parse(sessionStorage.getItem('corex-ai-chat-history:alice') || '[]')).toHaveLength(4)
  })

  it('requires an explicit approval before a write runs', async () => {
    streamChat.mockImplementationOnce(
      scripted([
        {
          type: 'message',
          message: {
            role: 'assistant',
            content: 'I will delete it.',
            tool_calls: [{ id: 'w1', name: 'delete_backend', arguments: { backend_id: 7 } }],
          },
        },
        {
          type: 'confirm_required',
          token: 'signed.token',
          call_id: 'w1',
          tool: 'delete_backend',
          arguments: { backend_id: 7 },
          destructive: true,
          description: 'Delete backend',
        },
        { type: 'done', status: 'awaiting_confirmation' },
      ]),
    )
    const user = await openAndSend('delete backend 7')
    expect(await screen.findByText('The assistant wants to make a destructive change')).toBeInTheDocument()
    expect(screen.getByPlaceholderText('Approve or reject the pending action first')).toBeDisabled()

    streamChat.mockImplementationOnce(
      scripted([
        { type: 'message', message: { role: 'tool', content: '{"ok":true}', tool_call_id: 'w1' } },
        { type: 'message', message: { role: 'assistant', content: 'Deleted.' } },
        { type: 'done', status: 'complete' },
      ]),
    )
    await user.click(screen.getByRole('button', { name: /Approve/ }))
    expect(await screen.findByText('Deleted.')).toBeInTheDocument()
    const second = streamChat.mock.calls[1][0] as ChatTurnRequest
    expect(second.confirmation).toEqual({ token: 'signed.token', approved: true })
    expect(screen.queryByText('The assistant wants to make a destructive change')).not.toBeInTheDocument()
    expect(sessionStorage.getItem('corex-ai-chat-pending:alice')).toBeNull()
  })

  it('sends a rejection and shows stream errors', async () => {
    streamChat.mockImplementationOnce(
      scripted([
        {
          type: 'confirm_required',
          token: 'tok',
          call_id: 'w1',
          tool: 'create_backend',
          arguments: {},
          destructive: false,
          description: '',
        },
        { type: 'done', status: 'awaiting_confirmation' },
      ]),
    )
    const user = await openAndSend('add a backend')
    await screen.findByText('The assistant wants to make a change')
    streamChat.mockImplementationOnce(scripted([{ type: 'error', message: 'Provider error: rate limited' }]))
    await user.click(screen.getByRole('button', { name: /Reject/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Provider error: rate limited')
    expect((streamChat.mock.calls[1][0] as ChatTurnRequest).confirmation).toEqual({ token: 'tok', approved: false })
  })

  it('keeps the approval card when the request never reaches the server', async () => {
    streamChat.mockImplementationOnce(
      scripted([
        { type: 'confirm_required', token: 'tok', call_id: 'w1', tool: 'create_backend', arguments: {}, destructive: false, description: '' },
        { type: 'done', status: 'awaiting_confirmation' },
      ]),
    )
    const user = await openAndSend('add a backend')
    await screen.findByText('The assistant wants to make a change')
    streamChat.mockImplementationOnce(async () => {
      throw new TypeError('Failed to fetch')
    })
    await user.click(screen.getByRole('button', { name: /Approve/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to fetch')
    expect(screen.getByText('The assistant wants to make a change')).toBeInTheDocument()
  })

  it('scopes the transcript to the signed-in user and clears it on logout', async () => {
    sessionStorage.setItem('corex-ai-chat-history:bob', JSON.stringify([{ role: 'user', content: 'bob secret' }]))
    sessionStorage.setItem('corex-ai-chat-history:alice', JSON.stringify([{ role: 'user', content: 'alice question' }]))
    const user = userEvent.setup()
    render(<ChatDrawer />)
    await user.click(await screen.findByRole('button', { name: 'Open AI assistant' }))
    expect(await screen.findByText('alice question')).toBeInTheDocument()
    expect(screen.queryByText('bob secret')).not.toBeInTheDocument()

    clearAiChatStorage()
    expect(sessionStorage.getItem('corex-ai-chat-history:alice')).toBeNull()
    expect(sessionStorage.getItem('corex-ai-chat-history:bob')).toBeNull()
  })

  it('remembers the model per provider', async () => {
    localStorage.setItem('corex-ai-chat-model:openai', 'gpt-5-mini')
    localStorage.setItem('corex-ai-chat-model:anthropic', 'claude-x')
    const user = userEvent.setup()
    render(<ChatDrawer />)
    await user.click(await screen.findByRole('button', { name: 'Open AI assistant' }))
    expect(await screen.findByDisplayValue('gpt-5-mini')).toBeInTheDocument()
  })

  it('marks viewers as read-only', async () => {
    status.mockResolvedValue({ data: { ...enabled, can_write: false } })
    const user = userEvent.setup()
    render(<ChatDrawer />)
    await user.click(await screen.findByRole('button', { name: 'Open AI assistant' }))
    expect(screen.getByText(/read-only/)).toBeInTheDocument()
  })
})
