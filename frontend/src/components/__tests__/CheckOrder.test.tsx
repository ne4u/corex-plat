/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import CheckOrder from '../CheckOrder'

const at = (path: string, flags: Record<string, boolean> = {}) =>
  render(<MemoryRouter initialEntries={[path]}><CheckOrder featureFlags={flags} /></MemoryRouter>)
const steps = () => within(screen.getByRole('navigation', { name: 'Checked in this order' })).getAllByRole('link').map((link) => link.textContent)

describe('CheckOrder', () => {
  it('lists the steps as the policy agent runs them', () => {
    at('/security-rules', { api_armor_enabled: true, agent_governance_enabled: true })
    expect(steps()).toEqual(['API Armor', 'Agent Governance', 'Business Logic', 'Risk Scoring', 'Security Rules', 'Rate Limits', 'WAF Signatures'])
    expect(screen.getByRole('link', { current: 'page' })).toHaveTextContent('Security Rules')
  })

  it('leaves out what is turned off', () => {
    at('/waf')
    expect(steps()).toEqual(['Business Logic', 'Risk Scoring', 'Security Rules', 'Rate Limits', 'WAF Signatures'])
  })

  it.each(['/', '/security-lists', '/verified-bots', '/captcha', '/api-armor'])('is not on %s, which is no step', (path) => {
    at(path)
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument()
  })
})
