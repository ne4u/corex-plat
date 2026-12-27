/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Certificates from '../Certificates'

const api = vi.hoisted(() => ({
  list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), issue: vi.fn(), upload: vi.fn(), inspect: vi.fn(), renew: vi.fn(),
  dnsProviders: vi.fn(), acmeCas: vi.fn(), issueStatus: vi.fn(), cancelIssue: vi.fn(),
}))
const dnsApi = vi.hoisted(() => ({ listAccounts: vi.fn(), createAccount: vi.fn(), publicIp: vi.fn() }))
const getTask = vi.hoisted(() => vi.fn())
const addNotification = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => ({
  certificates: api,
  dns: dnsApi,
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
  getTask,
}))
vi.mock('../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (v: string) => v, formatDate: (v: string) => v.slice(0, 10) }),
}))
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification }) }))

const refuse = (detail: string) => Promise.reject({ response: { data: { detail } } })
const inDays = (days: number) => new Date(Date.now() + days * 86_400_000 + 3_600_000).toISOString().replace('Z', '')
const acme = (id: number, name: string, x = {}) => ({
  id, name, domain: name, provider: 'letsencrypt', kind: 'server', auto_renew: true, acme_challenge: 'http', key_type: 'ecdsa-p384',
  not_before: inDays(-30), not_after: inDays(60), subject_cn: name, sans: name, used_by: [], ca_name: "Let's Encrypt", ...x,
})
const custom = (id: number, name: string, x = {}) => acme(id, name, { provider: 'custom', ca_name: null, ...x })
const job = (status: string, x = {}) => ({ task_id: 50, action: 'issue', status, created_at: 'then', updated_at: 'then', message: null, error: null, ...x })
const CERT = '-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----'
const KEY = '-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----'
const preview = { names: ['shop.example', 'www.shop.example'], issuer: 'Corp CA', not_before: inDays(-1), not_after: inDays(300), is_ca: false, key_matches: true, issuer_missing: false }

const show = async (certs: any[] = [], statuses: Record<number, any> = {}) => {
  api.list.mockResolvedValue({ data: certs })
  api.issueStatus.mockResolvedValue({ data: { statuses } })
  render(<MemoryRouter><Certificates /></MemoryRouter>)
  await waitFor(() => expect(screen.queryByText('Loading...')).not.toBeInTheDocument())
  await waitFor(() => expect(api.issueStatus).toHaveBeenCalled())
}
const row = (name: string) => screen.getAllByText(name)[0].closest('tr') as HTMLElement
const button = (name: string | RegExp) => screen.getByRole('button', { name })
const dialog = () => screen.getByRole('dialog')
const add = async (item: string) => {
  await userEvent.click(button('Add Certificate'))
  await userEvent.click(screen.getByRole('menuitem', { name: item }))
}

beforeEach(() => {
  vi.resetAllMocks()
  api.acmeCas.mockResolvedValue({ data: {
    cas: [{ id: 'letsencrypt', name: "Let's Encrypt", url: 'https://acme-v02.api.letsencrypt.org/directory' }, { id: 'zerossl', name: 'ZeroSSL', url: 'https://acme.zerossl.com/v2/DV90' }],
    default_id: 'letsencrypt', default_name: "Let's Encrypt",
  } })
  api.dnsProviders.mockResolvedValue({ data: {
    client: 'acme.sh',
    providers: [{ id: 'cloudflare', name: 'Cloudflare', acme_sh: { env: [{ name: 'CF_Token', label: 'API Token', type: 'password', required: true }] } }],
  } })
  dnsApi.listAccounts.mockResolvedValue({ data: [{ id: 9, name: 'cf-prod', provider: 'cloudflare' }, { id: 10, name: 'cf-test', provider: 'cloudflare' }] })
  api.create.mockResolvedValue({ data: { id: 1 } })
  api.update.mockResolvedValue({ data: {} })
  api.inspect.mockResolvedValue({ data: preview })
})

describe('the table', () => {
  it('says when there are no certificates', async () => {
    await show()
    expect(screen.getByText(/No certificates yet/)).toBeInTheDocument()
  })

  it('shows what expires first, who issued it and where it is used', async () => {
    await show([
      acme(1, 'fine.example', { used_by: [{ kind: 'listener', id: 1, name: 'https-in' }] }),
      acme(2, 'late.example', { not_before: inDays(-84), not_after: inDays(6), auto_renew: false, ca_name: 'ZeroSSL' }),
      custom(3, 'old.example', { not_after: inDays(-13), kind: 'ca' }),
      acme(4, 'new.example', { not_after: null, subject_cn: null, sans: null }),
    ])
    const names = screen.getAllByRole('row').slice(1).map((r) => within(r).getAllByRole('cell')[0].textContent)
    expect(names).toEqual(['new.example', 'old.exampleCA certificate', 'late.example', 'fine.example'])
    expect(row('fine.example')).toHaveTextContent('60 days left')
    expect(row('fine.example')).toHaveTextContent('Renews automatically')
    expect(row('fine.example')).toHaveTextContent('Listener https-in')
    expect(row('late.example')).toHaveTextContent('Does not renew automatically')
    expect(row('late.example')).toHaveTextContent('ZeroSSL')
    expect(within(row('late.example')).getByText('(6 days left)')).toHaveClass('text-red-400')
    expect(within(row('old.example')).getByText('(expired 12 days ago)')).toHaveClass('text-red-400')
    expect(row('old.example')).toHaveTextContent('Uploaded')
  })

  it('offers SSL Labs for server certificates only', async () => {
    await show([acme(1, 'a.example'), custom(2, 'corp-ca', { kind: 'ca' }), custom(3, 'mtls', { kind: 'client' })])
    const offered = (name: string) => within(row(name)).queryByRole('button', { name: 'SSL Labs' }) !== null
    expect([offered('a.example'), offered('corp-ca'), offered('mtls')]).toEqual([true, false, false])
  })

  it('opens the full text of a failed renewal', async () => {
    const message = 'Timeout during connect\nsecond line with the reason'
    await show([acme(1, 'a.example')], { 1: job('failed', { action: 'renew', message }) })
    expect(await screen.findByText('Renewal failed')).toBeInTheDocument()
    await userEvent.click(button('Timeout during connect'))
    expect(dialog()).toHaveTextContent('second line with the reason')
    expect(dialog()).toHaveTextContent('still in use')
  })
})

describe('jobs', () => {
  it('can cancel one that was started before the page was opened', async () => {
    await show([acme(1, 'a.example')], { 1: job('running') })
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel issuing' }))
    expect(api.cancelIssue).toHaveBeenCalledWith(50)
  })

  it('loads the certificates again when one ends', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      await show([acme(1, 'a.example')], { 1: job('running') })
      await screen.findByText('Running...')
      expect(api.list).toHaveBeenCalledTimes(1)
      api.issueStatus.mockResolvedValue({ data: { statuses: { 1: job('success') } } })
      await vi.advanceTimersByTimeAsync(5100)
      expect(await screen.findByText('Success')).toBeInTheDocument()
      expect(api.list).toHaveBeenCalledTimes(2)
      const polls = api.issueStatus.mock.calls.length
      await vi.advanceTimersByTimeAsync(20_000)
      expect(api.issueStatus).toHaveBeenCalledTimes(polls)
    } finally {
      vi.useRealTimers()
    }
  })

  it('says why issuing is refused', async () => {
    api.issue.mockImplementation(() => refuse('Select a saved DNS account'))
    await show([acme(1, 'a.example', { not_after: null })])
    await userEvent.click(button('Issue'))
    await userEvent.click(within(dialog()).getByRole('button', { name: 'Issue' }))
    expect(await within(dialog()).findByRole('alert')).toHaveTextContent('Select a saved DNS account')
  })

  it('reports what a bulk renewal did', async () => {
    api.renew.mockResolvedValue({ data: { task_id: 7 } })
    getTask.mockResolvedValue({ data: { status: 'failed', result: { renewed: ['a'], errors: [{ cert: 'b', message: 'x' }] } } })
    await show([acme(1, 'a')])
    await userEvent.click(button('Bulk Renew Now'))
    await userEvent.click(button('Renew Now'))
    await waitFor(() => expect(addNotification).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: 'Renewed: a. Not renewed: b. The table shows why.' })))
    expect(button('Bulk Renew Now')).toBeEnabled()
  })
})

describe('deleting', () => {
  it('asks first', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    await show([acme(1, 'a.example')])
    await userEvent.click(button('Delete'))
    expect(confirm.mock.calls[0][0]).toContain('"a.example"')
    expect(api.remove).not.toHaveBeenCalled()
  })

  it('says why it is refused', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    api.remove.mockImplementation(() => refuse("still used by listener 'https-in'"))
    await show([acme(1, 'a.example')])
    await userEvent.click(button('Delete'))
    await waitFor(() => expect(addNotification).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: "still used by listener 'https-in'" })))
  })
})

describe('getting a certificate', () => {
  const save = () => userEvent.click(within(dialog()).getByRole('button', { name: 'Save' }))

  it('needs no more than a domain, and offers to issue it', async () => {
    await show()
    api.list.mockResolvedValue({ data: [acme(1, 'example.com', { not_after: null, subject_cn: null, sans: null })] })
    await add('Get a free certificate')
    expect(screen.getByLabelText('Domain')).toHaveFocus()
    await userEvent.type(screen.getByLabelText('Domain'), 'https://Example.com/shop')
    await userEvent.tab()
    expect(screen.getByLabelText('Domain')).toHaveValue('example.com')
    expect(screen.getByLabelText('Name')).toHaveValue('example.com')
    await userEvent.click(button('www.example.com'))
    await userEvent.type(screen.getByLabelText('More names (optional)'), 'shop.example.com')
    await save()
    expect(api.create).toHaveBeenCalledWith({
      name: 'example.com', provider: 'letsencrypt', domain: 'example.com', extra_domains: 'www.example.com, shop.example.com', is_wildcard: false,
      acme_challenge: 'http', auto_renew: true, acme_ca: null, email: null, key_type: 'ecdsa-p384',
    })
    expect(await screen.findByText('Issue Certificate')).toBeInTheDocument()
  })

  it('checks a wildcard through DNS, with a saved account', async () => {
    await show()
    await add('Get a free certificate')
    await userEvent.type(screen.getByLabelText('More names (optional)'), 'www.example.com other.example ')
    await userEvent.type(screen.getByLabelText('Domain'), '*.example.com')
    expect(screen.queryByRole('radio')).not.toBeInTheDocument()
    await save()
    expect(within(dialog()).getByRole('alert')).toHaveTextContent('Choose a saved DNS account')
    expect(api.create).not.toHaveBeenCalled()
    await userEvent.selectOptions(screen.getByLabelText('DNS account'), '9')
    await save()
    // The CA would refuse www. next to the wildcard that has it.
    expect(api.create.mock.calls[0][0]).toMatchObject({ domain: 'example.com', is_wildcard: true, acme_challenge: 'dns', dns_account_id: 9, extra_domains: 'other.example' })
    expect(api.create.mock.calls[0][0].dns_credentials).toBeUndefined()
  })

  it('uses the only DNS account, or a new one, without losing what was typed', async () => {
    dnsApi.listAccounts.mockResolvedValue({ data: [] })
    dnsApi.createAccount.mockResolvedValue({ data: { id: 11, name: 'fresh', provider: 'cloudflare' } })
    await show()
    await add('Get a free certificate')
    await userEvent.type(screen.getByLabelText('Domain'), 'example.com')
    await userEvent.click(screen.getByRole('radio', { name: /Through DNS/ }))
    await userEvent.click(button('Add account'))
    await userEvent.type(within(dialog()).getByLabelText('Account name'), 'fresh')
    await userEvent.selectOptions(within(dialog()).getByLabelText('Provider'), 'cloudflare')
    await userEvent.click(within(dialog()).getByRole('button', { name: /save/i }))
    expect(await screen.findByLabelText('Domain')).toHaveValue('example.com')
    expect(api.create).not.toHaveBeenCalled()
    await save()
    expect(api.create.mock.calls[0][0]).toMatchObject({ dns_account_id: 11, acme_challenge: 'dns' })
  })

  it('keeps what it does not show when editing', async () => {
    await show([acme(1, 'a.example', { name: 'main', acme_challenge: 'dns', dns_provider: 'cloudflare', dns_credentials_set: true, acme_ca: 'https://ca.corp.example/dir', extra_domains: 'b.example, www.b.example' })])
    await userEvent.click(button('Edit'))
    expect(screen.getByRole('option', { name: 'Credentials saved with this certificate (Cloudflare)' })).toBeInTheDocument()
    expect(screen.getByDisplayValue('https://ca.corp.example/dir')).toBeVisible()
    await userEvent.type(screen.getByLabelText('Name'), '2')
    await save()
    expect(api.update).toHaveBeenCalledWith(1, expect.objectContaining({ name: 'main2', domain: 'a.example', extra_domains: 'b.example, www.b.example', acme_ca: 'https://ca.corp.example/dir', acme_challenge: 'dns' }))
    expect(api.update.mock.calls[0][1]).not.toHaveProperty('dns_account_id')
  })

  it('shows an error of the server in the dialog', async () => {
    api.create.mockImplementation(() => refuse('Invalid domain'))
    await show()
    await add('Get a free certificate')
    await userEvent.type(screen.getByLabelText('Domain'), 'a_b.example')
    await save()
    expect(await within(dialog()).findByRole('alert')).toHaveTextContent('Invalid domain')
  })
})

describe('own certificates', () => {
  const save = () => userEvent.click(within(dialog()).getByRole('button', { name: 'Save' }))
  const choose = (...files: File[]) => userEvent.upload(within(dialog()).getByLabelText('Choose files', { selector: 'input' }), files)

  it('takes files in any order and shows what is in them before saving', async () => {
    await show()
    await add('Upload your own')
    await choose(new File([KEY], 'a.key'), new File([`text\n${CERT}`], 'a.crt'), new File(['0x30'], 'a.pfx'))
    expect(await screen.findByText(/No PEM certificate or key in a\.pfx/)).toBeInTheDocument()
    expect(await screen.findByTestId('certificate-preview')).toHaveTextContent('shop.example, www.shop.example')
    expect(screen.getByTestId('certificate-preview')).toHaveTextContent('The private key belongs to this certificate.')
    expect(screen.getByLabelText('Name')).toHaveValue('shop.example')
    await save()
    expect(api.create).toHaveBeenCalledWith({ name: 'shop.example', kind: 'server', provider: 'custom', fullchain: CERT, key: KEY })
  })

  it('adds up files that are chosen one after the other', async () => {
    const issuer = CERT.replace('leaf', 'issuer')
    await show()
    await add('Upload your own')
    await choose(new File([CERT], 'a.crt'))
    await waitFor(() => expect(screen.getByLabelText('Certificate')).toHaveValue(CERT))
    await choose(new File([issuer], 'issuer.crt'))
    await waitFor(() => expect(screen.getByLabelText('Certificate')).toHaveValue(`${CERT}\n${issuer}`))
    await choose(new File([KEY], 'a.key'))
    await waitFor(() => expect(screen.getByLabelText('Private Key')).toHaveValue(KEY))
    expect(screen.getByLabelText('Certificate')).toHaveValue(`${CERT}\n${issuer}`)
  })

  it('takes dropped files, and both parts from one paste', async () => {
    await show()
    await add('Upload your own')
    fireEvent.drop(screen.getByText(/or drop them here/), { dataTransfer: { files: [new File([CERT], 'a.pem')] } })
    await waitFor(() => expect(screen.getByLabelText('Certificate')).toHaveValue(CERT))
    await userEvent.click(screen.getByLabelText('Certificate'))
    await userEvent.paste(`${KEY}\n${CERT}`)
    expect(screen.getByLabelText('Private Key')).toHaveValue(KEY)
    expect(screen.getByLabelText('Certificate')).toHaveValue(CERT)
  })

  it('warns about a key of another certificate and a missing issuer', async () => {
    api.inspect.mockResolvedValue({ data: { ...preview, key_matches: false, issuer_missing: true } })
    await show()
    await add('Upload your own')
    await choose(new File([CERT + KEY], 'a.pem'))
    expect(await screen.findByText('The private key belongs to another certificate.')).toBeInTheDocument()
    expect(screen.getByText(/The certificate of Corp CA is not included/)).toBeInTheDocument()
  })

  it('replaces the files of one certificate, and forgets the key after that', async () => {
    api.upload.mockImplementationOnce(() => refuse('Private key does not match certificate')).mockResolvedValue({ data: {} })
    await show([custom(1, 'one'), custom(2, 'two')])
    await userEvent.click(within(row('one')).getByRole('button', { name: 'Replace the certificate' }))
    await choose(new File([CERT + KEY], 'a.pem'))
    await save()
    expect(await within(dialog()).findByText('Private key does not match certificate')).toBeInTheDocument()
    await save()
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(api.upload).toHaveBeenLastCalledWith(1, { fullchain: CERT, key: KEY })
    await userEvent.click(within(row('two')).getByRole('button', { name: 'Replace the certificate' }))
    expect(screen.getByLabelText('Private Key')).toHaveValue('')
  })

  it('does not carry a key over to a dialog opened from behind this one', async () => {
    await show([custom(1, 'one'), custom(2, 'two')])
    await userEvent.click(within(row('one')).getByRole('button', { name: 'Replace the certificate' }))
    await choose(new File([CERT + KEY], 'a.pem'))
    await waitFor(() => expect(screen.getByLabelText('Private Key')).toHaveValue(KEY))
    await userEvent.click(within(row('two')).getByRole('button', { name: 'Replace the certificate' }))
    expect(within(dialog()).getByRole('heading')).toHaveTextContent('two')
    expect(screen.getByLabelText('Private Key')).toHaveValue('')
  })

  it('does not take a new key without its certificate', async () => {
    await show([custom(1, 'one')])
    await userEvent.click(button('Edit'))
    await userEvent.click(screen.getByLabelText('Private Key'))
    await userEvent.paste(KEY)
    await save()
    expect(within(dialog()).getByRole('alert')).toHaveTextContent('Add both the certificate and the private key')
    expect(api.update).not.toHaveBeenCalled()
    await userEvent.clear(screen.getByLabelText('Private Key'))
    await save()
    expect(api.update).toHaveBeenCalledWith(1, { name: 'one', kind: 'server' })
  })

  it('needs no key for a CA', async () => {
    api.inspect.mockResolvedValue({ data: { ...preview, names: ['Corp Root'], is_ca: true, key_matches: null } })
    await show()
    await add('Upload your own')
    await choose(new File([CERT], 'ca.pem'))
    await userEvent.click(await screen.findByRole('button', { name: /This is a CA certificate/ }))
    expect(screen.queryByLabelText('Private Key')).not.toBeInTheDocument()
    await save()
    expect(api.create).toHaveBeenCalledWith({ name: 'Corp Root', kind: 'ca', provider: 'custom', fullchain: CERT, key: '' })
  })
})
