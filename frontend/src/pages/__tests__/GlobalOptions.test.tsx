/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import GlobalOptions from '../GlobalOptions'

const me = vi.hoisted(() => vi.fn())
vi.mock('../../services/api', () => ({ auth: { me } }))
vi.mock('../../components/globalOptions/FeaturesTab', () => ({ default: () => 'the features' }))
vi.mock('../../components/globalOptions/ClientTab', () => ({ default: () => 'the client' }))
vi.mock('../../components/globalOptions/PerformanceTab', () => ({ default: () => 'the performance' }))
vi.mock('../../components/globalOptions/CiphersTab', () => ({ default: () => 'the ciphers' }))
vi.mock('../../components/globalOptions/ResponsePagesTab', () => ({ default: () => 'the pages' }))
vi.mock('../../components/globalOptions/DirectivesTab', () => ({ default: () => 'the directives' }))

function Address() {
  const { search } = useLocation()
  return <output>{search}</output>
}
const show = (role: string, path = '/global-options') => {
  me.mockResolvedValue({ data: { role } })
  render(<MemoryRouter initialEntries={[path]}><GlobalOptions /><Address /></MemoryRouter>)
}

it('opens the tab of the address, and keeps the address in step', async () => {
  show('admin', '/global-options?tab=pages')
  expect(await screen.findByText('the pages')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: /Client identification/ }))
  expect(screen.getByText('the client')).toBeInTheDocument()
  expect(screen.getByRole('status')).toHaveTextContent('?tab=client')
})

it('shows others only the tabs that they may use', async () => {
  show('operator')
  expect(await screen.findByText('the ciphers')).toBeInTheDocument()
  expect(screen.getAllByRole('button').map((tab) => tab.textContent?.trim())).toEqual(['Ciphers', 'Response pages'])
})

it('tells others why a link to another tab does not work', async () => {
  show('viewer', '/global-options?tab=client')
  expect(await screen.findByText('Only administrators can open “Client identification”.')).toBeInTheDocument()
  expect(screen.queryByText('the client')).not.toBeInTheDocument()
})
