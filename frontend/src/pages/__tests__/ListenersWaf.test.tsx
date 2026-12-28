/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import Listeners from '../Listeners'

const api = vi.hoisted(() => {
  const list = (data: unknown = []) => ({ list: vi.fn(async () => ({ data })) })
  const listener = (id: number, name: string, more = {}) => ({ id, name, bind_address: '0.0.0.0', bind_port: 8000 + id, mode: 'http', protocol: 'http', enabled: true, default_backend_id: null, certificates: [], options: {}, ...more })
  const policy = (id: number, more = {}) => ({ id, name: `policy ${id}`, enabled: true, listener_id: null, backend_id: null, engine: 'On', action: 'block', ...more })
  return {
    listeners: list([listener(1, 'shop'), listener(2, 'api'), listener(3, 'blog', { default_backend_id: 5 }), listener(4, 'old'), listener(5, 'new'), listener(6, 'mail', { mode: 'tcp', protocol: 'tcp' })]),
    wafRules: { ...list([
      policy(1, { listener_id: 1 }), policy(2, { listener_id: 2, engine: 'DetectionOnly' }), policy(3, { backend_id: 5, action: 'log' }), policy(4, { listener_id: 4, enabled: false }),
    ]), update: vi.fn() },
    backends: list(), certificates: list(), ciphers: list(), routingRules: list(), errorPages: list(), mcp: list(),
    settings: new Proxy({}, { get: () => async () => ({ data: {} }) }),
    apiArmor: { settings: { get: async () => ({ data: {} }) } },
    getErrorDetail: () => 'the reason',
  }
})
vi.mock('../../services/api', () => api)
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn(), trackTask: vi.fn() }) }))

const Place = () => { const { pathname, search } = useLocation(); return <p>at {pathname}{search}</p> }

it('says what the WAF does for each listener, and turns nothing off by a click on it', async () => {
  render(<MemoryRouter><Routes><Route path="/" element={<Listeners />} /><Route path="*" element={<Place />} /></Routes></MemoryRouter>)
  const cell = async (name: string) => (await screen.findByText(name)).closest('tr')!.children[10]
  await screen.findByText('Block')
  expect(await cell('shop')).toHaveTextContent('BlockConfigure')
  expect(await cell('api')).toHaveTextContent('Detect onlyConfigure')
  // By the policy for its backend.
  expect(await cell('blog')).toHaveTextContent('Detect onlyConfigure')
  expect(await cell('old')).toHaveTextContent('DisabledConfigure')
  expect(await cell('new')).toHaveTextContent('Attach WAF')
  expect((await cell('mail')).textContent).toBe('-')
  await userEvent.click(screen.getByText('Block'))
  expect(api.wafRules.update).not.toHaveBeenCalled()
  await userEvent.click((await cell('blog')).querySelector('button')!)
  expect(await screen.findByText('at /waf?edit=3')).toBeInTheDocument()
})
