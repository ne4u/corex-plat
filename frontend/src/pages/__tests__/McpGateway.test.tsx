/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import McpGateway from '../McpGateway'

const h = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('../../services/api', () => ({ settings: { get: h.get }, mcp: {} }))
vi.mock('../../components/mcp/McpOverviewTab', () => ({ default: () => <p>overview here</p> }))
vi.mock('../../components/mcp/McpServersTab', () => ({ default: () => <p>servers here</p> }))
vi.mock('../../components/mcp/McpIdentitiesTab', () => ({ default: () => <p>identities here</p> }))
vi.mock('../../components/mcp/McpPoliciesTab', () => ({ default: () => <p>policies here</p> }))

const Address = () => <output>{useLocation().search}</output>
const show = (address: string) => render(<MemoryRouter initialEntries={[address]}><McpGateway /><Address /></MemoryRouter>)

beforeEach(() => { h.get.mockReset().mockResolvedValue({ data: { value: 'false' } }) })

describe('MCP Gateway page', () => {
  it('opens the tab of the address, and puts the open tab there', async () => {
    show('/mcp-gateway?tab=servers')
    expect(await screen.findByText('servers here')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Policies' }))
    expect(await screen.findByText('policies here')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('?tab=policies')
    await userEvent.click(screen.getByRole('button', { name: 'Overview' }))
    expect(screen.getByText('overview here')).toBeInTheDocument()
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })

  it.each(['/mcp-gateway', '/mcp-gateway?tab=dashboard'])('starts with the overview at %s', async (address) => {
    show(address)
    expect(await screen.findByText('overview here')).toBeInTheDocument()
  })

  it('leads to agent governance for what is managed there', async () => {
    h.get.mockResolvedValue({ data: { value: 'true' } })
    show('/mcp-gateway?tab=identities')
    expect(await screen.findByRole('link', { name: 'Open Agent Governance' })).toHaveAttribute('href', '/agent-governance?tab=identities')
    expect(screen.queryByText('identities here')).not.toBeInTheDocument()
  })
})
