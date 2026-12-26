/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import DnsLookup from '../DnsLookup'

const api = vi.hoisted(() => ({ lookup: vi.fn(), trace: vi.fn() }))
vi.mock('../../services/api', () => ({
  dns: api,
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))

const record = (value: string, extra = {}) => ({ name: 'example.com', type: 'A', ttl: 300, value, follow: value, ...extra })
const result = (id: string, records: any[], extra = {}) => ({
  name: 'example.com', type: 'A', server: { id, name: id, address: '192.0.2.53' }, command: `dig @${id} example.com A`,
  error: null, status: 'NOERROR', flags: [], ms: 20, nsid: null, notes: [], records, raw: `;; from ${id}`, ...extra,
})

async function lookUp(results: any[], name = 'example.com') {
  api.lookup.mockResolvedValue({ data: results })
  const user = userEvent.setup()
  render(<DnsLookup />)
  await user.type(screen.getByLabelText('Names or IP addresses'), `${name}{Enter}`)
  return user
}

describe('DNS lookup', () => {
  beforeEach(() => vi.clearAllMocks())

  it('asks the selected servers for the selected types', async () => {
    api.lookup.mockResolvedValue({ data: [] })
    const user = userEvent.setup()
    render(<DnsLookup />)
    await user.click(screen.getByRole('button', { name: 'MX' }))
    await user.selectOptions(screen.getByLabelText('More types'), 'SRV')
    expect(screen.getByRole('button', { name: 'SRV' })).toHaveAttribute('aria-pressed', 'true')
    await user.click(screen.getByRole('button', { name: 'Google' }))
    await user.click(screen.getByText('More options'))
    await user.click(screen.getByRole('checkbox', { name: /No recursion/ }))
    // A server that was typed but not added yet is meant to be asked too.
    await user.type(screen.getByLabelText('Other server'), 'NS1.example.net')
    await user.type(screen.getByLabelText('Names or IP addresses'), 'example.com{Shift>}{Enter}{/Shift}example.org{Enter}')
    expect(api.lookup).toHaveBeenCalledExactlyOnceWith({
      names: ['example.com', 'example.org'],
      types: ['A', 'MX', 'SRV'],
      servers: ['system', 'authoritative', 'cloudflare', 'ns1.example.net'],
      dnssec: false, recurse: false, tcp: false, nsid: false,
    })
    await user.click(await screen.findByRole('button', { name: 'Remove ns1.example.net' }))
    expect(screen.queryByRole('button', { name: 'ns1.example.net' })).not.toBeInTheDocument()
  })

  it('shows servers with the same records as one answer', async () => {
    await lookUp([
      result('one', [record('192.0.2.1'), record('192.0.2.2', { ttl: 60 })]),
      // Another order, age and signature do not make another answer.
      result('two', [record('192.0.2.2', { ttl: 12 }), record('192.0.2.1'), record('sig', { type: 'RRSIG', follow: null })]),
    ])
    expect(await screen.findByText('All 2 servers agree')).toBeInTheDocument()
    expect(screen.getAllByText('192.0.2.1')).toHaveLength(1)
    expect(screen.getByText('TTL 12–60')).toBeInTheDocument()
    expect(screen.queryByText('sig')).not.toBeInTheDocument()
    expect(screen.getByText('Signed with DNSSEC')).toBeInTheDocument()
  })

  it('tells different answers from servers that failed', async () => {
    await lookUp([
      result('one', [record('192.0.2.1')]),
      result('two', [record('192.0.2.9')]),
      result('three', [], { error: 'No answer in time', status: null, ms: null }),
    ])
    expect(await screen.findByText('2 different answers')).toBeInTheDocument()
    expect(screen.getByText('1 server gave no answer')).toBeInTheDocument()
    expect(screen.getByText('No answer in time')).toBeInTheDocument()
    expect(screen.getByText(/This is normal for a while/)).toBeInTheDocument()
  })

  it('does not call it normal when a server could not get an answer', async () => {
    await lookUp([
      result('one', [record('192.0.2.1')]),
      result('two', [], { status: 'SERVFAIL', notes: ['EDE 9 (DNSKEY Missing)'] }),
    ])
    expect(await screen.findByText(/could not get an answer \(SERVFAIL\)/)).toBeInTheDocument()
    expect(screen.getByText('EDE 9 (DNSKEY Missing)')).toBeInTheDocument()
    expect(screen.queryByText(/This is normal for a while/)).not.toBeInTheDocument()
  })

  it.each([
    ['NXDOMAIN', 'This name does not exist (NXDOMAIN)'],
    ['NOERROR', 'No A records'],
    ['NOTIMP', 'The server answered NOTIMP'],
  ])('explains an answer without records (%s)', async (status, text) => {
    await lookUp([result('one', [], { status })])
    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('looks up a name in an answer with one click', async () => {
    const user = await lookUp([result('one', [record('10 mail.example.com.', { type: 'MX', follow: 'mail.example.com' })], { type: 'MX' })])
    await user.click(await screen.findByRole('button', { name: '10 mail.example.com.' }))
    expect(screen.getByLabelText('Names or IP addresses')).toHaveValue('mail.example.com')
    expect(api.lookup).toHaveBeenLastCalledWith(expect.objectContaining({ names: ['mail.example.com'], types: ['A', 'AAAA'] }))
  })

  it('shows the trace and the dig output of a question', async () => {
    const user = await lookUp([result('one', [record('192.0.2.1')])])
    api.trace.mockResolvedValue({ data: { error: 'No name server of com gave an answer', steps: [
      { zone: '.', server: { name: 'a.root', address: '192.0.2.10' }, ms: 5, status: 'NOERROR', next_zone: 'com', nameservers: ['a.gtld', 'b.gtld', 'c.gtld', 'd.gtld', 'e.gtld'], records: [], failed: [] },
      { zone: 'com', server: null, ms: null, status: null, next_zone: null, nameservers: [], records: [], failed: [{ server: 'a.gtld', error: 'No answer in time' }] },
    ] } })
    await user.click(await screen.findByRole('button', { name: 'Trace from the root' }))
    expect(api.trace).toHaveBeenCalledWith('example.com', 'A')
    const steps = await screen.findAllByText(/a\.root answered in 5 ms|a\.gtld: No answer in time/)
    expect(steps).toHaveLength(2)
    expect(screen.getByText(/and 1 more/)).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('No name server of com gave an answer')
    await user.click(screen.getByRole('button', { name: 'Hide trace' }))
    expect(screen.queryByText(/a\.root answered/)).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Dig output' }))
    expect(within(screen.getByRole('region', { name: 'example.com A' })).getByText(/from one/)).toBeInTheDocument()
  })

  it('says what is missing or wrong', async () => {
    const user = userEvent.setup()
    render(<DnsLookup />)
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Enter a name or an IP address.')
    await user.click(screen.getByRole('button', { name: 'A' }))
    await user.type(screen.getByLabelText('Names or IP addresses'), 'example.com{Enter}')
    expect(screen.getByRole('alert')).toHaveTextContent('Choose at least one record type and one server.')
    expect(api.lookup).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'A' }))
    api.lookup.mockRejectedValue({ response: { data: { detail: 'This takes 104 lookups' } } })
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('This takes 104 lookups'))
  })
})
