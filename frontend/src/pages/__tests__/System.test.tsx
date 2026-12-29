/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import System from '../System'

vi.mock('../../components/system/UsersTab', () => ({ default: () => 'the users' }))
vi.mock('../../components/system/AiTab', () => ({ default: () => 'the keys' }))
vi.mock('../../components/system/ServicesTab', () => ({ default: () => 'the services' }))
vi.mock('../../components/system/SnapshotsView', () => ({ default: () => 'the snapshots' }))
vi.mock('../../components/system/ArchiveView', () => ({ default: () => 'the archive' }))
vi.mock('../../components/system/TerraformView', () => ({ default: () => 'the project' }))
vi.mock('../../components/system/HostDefenseTab', () => ({ default: () => 'the defense' }))
vi.mock('../../components/system/HaTab', () => ({ default: () => 'the nodes' }))
vi.mock('../../components/system/PolicyAgentView', () => ({ default: () => 'the agent' }))
vi.mock('../../components/system/TablesView', () => ({ default: () => 'the tables' }))
vi.mock('../../components/system/ValkeyView', () => ({ default: () => 'the store' }))

function Address() {
  const { pathname, search } = useLocation()
  return <output>{pathname + search}</output>
}
const show = (path: string) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes><Route path="/system" element={<System />} /><Route path="*" element={null} /></Routes>
    <Address />
  </MemoryRouter>,
)
const address = () => screen.getByRole('status').textContent

it.each([
  ['/system', 'the users', '/system'],
  ['/system?tab=hostDefense', 'the defense', '/system?tab=hostDefense'],
  ['/system?tab=snapshots', 'the snapshots', '/system?tab=backup'],
  ['/system?tab=policyAgent', 'the agent', '/system?tab=diagnostics'],
  ['/system?tab=tables', 'the tables', '/system?tab=diagnostics&view=tables'],
  ['/system?tab=valkey', 'the store', '/system?tab=diagnostics&view=valkey'],
  ['/system?tab=toString', 'the users', '/system?tab=toString'],
])('%s shows %s', (path, text, then) => {
  show(path)
  expect(screen.getByText(text)).toBeInTheDocument()
  expect(address()).toBe(then)
})

it('sends the feature switches to Global Options, where they are now', () => {
  show('/system?tab=features')
  expect(address()).toBe('/global-options')
})

it('keeps the view of a tab in the address, and forgets it with the tab', async () => {
  show('/system?tab=backup')
  await userEvent.click(screen.getByRole('button', { name: 'Full backup' }))
  expect(screen.getByText('the archive')).toBeInTheDocument()
  expect(address()).toBe('/system?tab=backup&view=archive')
  await userEvent.click(screen.getByRole('button', { name: /Diagnostics/ }))
  expect(address()).toBe('/system?tab=diagnostics')
})
