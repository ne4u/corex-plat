/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import RoutingRules from '../RoutingRules'

const mocks = vi.hoisted(() => ({ list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), reorder: vi.fn(), notify: vi.fn() }))

vi.mock('../../../services/api', () => ({
  backendRules: mocks,
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))
vi.mock('../../../contexts/NotificationContext', () => {
  const value = { addNotification: mocks.notify }
  return { useNotifications: () => value }
})

const listeners = [
  { id: 3, name: 'postgres', protocol: 'tcp', mode: 'tcp' },
  { id: 1, name: 'edge', protocol: 'http', mode: 'http' },
  { id: 2, name: 'internal', protocol: 'http', mode: 'http' },
]
const backends = [{ id: 7, name: 'web' }, { id: 8, name: 'api' }]
const rule = (id: number, backend_id: number, value: string, extra = {}) => ({
  id, listener_id: 1, backend_id, priority: id, enabled: true, name: `host_${value}`, condition_type: 'host', condition_name: '', operator: 'eq', value, conditions: [], ...extra,
})

const show = async (rules: any[] = []) => {
  mocks.list.mockResolvedValue({ data: rules })
  render(<RoutingRules listeners={listeners} backends={backends} />)
  await waitFor(() => expect(mocks.list).toHaveBeenCalled())
}
const click = (name: string | RegExp) => userEvent.click(screen.getByRole('button', { name }))
const add = () => click('Add Rule')
const hosts = () => screen.getByLabelText('Hostnames')
const backend = () => screen.getByLabelText('Send to backend')
const type = (text: string) => userEvent.type(hosts(), text)

beforeEach(() => {
  vi.resetAllMocks()
  localStorage.clear()
  mocks.create.mockResolvedValue({ data: {} })
  mocks.update.mockResolvedValue({ data: {} })
  mocks.remove.mockResolvedValue({ data: {} })
})

describe('adding rules', () => {
  it('needs only a hostname and a backend', async () => {
    await show([rule(4, 7, 'old.example')])
    await add()
    expect(screen.queryByRole('option', { name: 'postgres' })).not.toBeInTheDocument()
    expect(hosts()).toHaveFocus()
    await userEvent.keyboard('Example.com')
    await userEvent.selectOptions(backend(), 'web')
    await click('Save')

    expect(mocks.create).toHaveBeenCalledExactlyOnceWith({
      listener_id: 1, backend_id: 7, enabled: true, priority: 5,
      condition_type: 'host', condition_name: '', operator: 'eq', value: 'example.com',
      conditions: [{ condition_type: 'host', condition_name: '', operator: 'eq', value: 'www.example.com', join: 'or' }],
    })
    await waitFor(() => expect(screen.queryByLabelText('Hostnames')).not.toBeInTheDocument())
  })

  it('stays open for the next one and keeps the settings', async () => {
    await show()
    await add()
    await type('a.example')
    await userEvent.selectOptions(backend(), 'api')
    await userEvent.selectOptions(screen.getByLabelText('Listener'), 'internal')
    await click('Save and add another')

    expect(await screen.findByRole('status')).toHaveTextContent('a.example, www.a.example → api')
    expect(hosts()).toHaveFocus()
    expect(hosts()).toHaveValue('')
    await type('b.example')
    await click('Save')
    expect(mocks.create).toHaveBeenLastCalledWith(expect.objectContaining({ value: 'b.example', backend_id: 8, listener_id: 2 }))
  })

  it('starts with the settings of the last rule', async () => {
    await show()
    await add()
    await click('Path or other condition')
    await userEvent.selectOptions(screen.getByLabelText('Type'), 'Header')
    await userEvent.selectOptions(screen.getByLabelText('Operator'), 'contains')
    await userEvent.type(screen.getByLabelText('Name'), 'X-Tenant')
    await userEvent.type(screen.getByLabelText('Value'), 'acme')
    await userEvent.selectOptions(backend(), 'api')
    await click('Save')
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument())

    await add()
    expect(screen.getByLabelText('Type')).toHaveDisplayValue('Header')
    expect(screen.getByLabelText('Operator')).toHaveDisplayValue('contains')
    expect(screen.getByLabelText('Value')).toHaveValue('')
    expect(backend()).toHaveDisplayValue('api')
  })

  it('forgets a backend that is gone', async () => {
    localStorage.setItem('corex_last_routing_rule', JSON.stringify({ listenerId: '99', backendId: '99', byHost: true }))
    await show()
    await add()
    expect(backend()).toHaveValue('')
    expect(screen.getByLabelText('Listener')).toHaveDisplayValue('edge')
  })

  it('takes a pasted list, and more hosts than fit in one rule', async () => {
    await show()
    await add()
    hosts().focus()
    await userEvent.paste('a.example\nb.example, https://c.example/ d.x.example')
    expect(screen.getByText(/Saved as 2 rules/)).toBeInTheDocument()
    await click('Also match www.b.example')
    await userEvent.selectOptions(backend(), 'web')
    await click('Save')
    await waitFor(() => expect(mocks.create).toHaveBeenCalledTimes(2))
    const saved = mocks.create.mock.calls.map(([r]) => [r.priority, r.value, ...r.conditions.map((c: any) => c.value)])
    expect(saved).toEqual([[1, 'a.example', 'www.a.example', 'b.example', 'c.example', 'www.c.example'], [2, 'd.x.example']])
  })

  it('makes a hostname of what comes before a space or comma', async () => {
    await show()
    await add()
    await type('a.example b.example,c.example')
    expect(screen.getAllByRole('button', { name: /^Remove / }).map((b) => b.getAttribute('aria-label'))).toEqual(['Remove a.example', 'Remove b.example'])
    expect(hosts()).toHaveValue('c.example')
    fireEvent.change(hosts(), { target: { value: 'c.example d.example ' } })
    expect(screen.getByRole('button', { name: 'Remove d.example' })).toBeInTheDocument()
  })

  it('takes the hostnames along to the other conditions, but never drops some', async () => {
    await show()
    await add()
    await type('a.example b.example c.example ')
    await click('Path or other condition')
    expect(screen.getByRole('alert')).toHaveTextContent('A rule holds up to 5 hostnames.')
    await click('Remove c.example')
    await click('Path or other condition')
    expect(screen.getAllByLabelText('Value').map((i) => (i as HTMLInputElement).value)).toEqual(['a.example', 'www.a.example', 'b.example', 'www.b.example'])
    await click('Hostname')
    expect(screen.getAllByRole('button', { name: /^Remove / })).toHaveLength(2)
  })

  it('does not add a saved part again after a failure', async () => {
    mocks.create.mockResolvedValueOnce({ data: {} }).mockRejectedValueOnce({ response: { data: { detail: 'No room' } } })
    await show()
    await add()
    hosts().focus()
    await userEvent.paste('a.example b.example c.example')
    await userEvent.selectOptions(backend(), 'web')
    await click('Save')
    expect(await screen.findByRole('alert')).toHaveTextContent('No room')
    await click('Save')
    expect(mocks.create.mock.calls.map(([r]) => r.value)).toEqual(['a.example', 'c.example', 'c.example'])
  })

  it('says what is missing instead of failing silently', async () => {
    await show()
    await add()
    expect(backend()).toBeRequired()
    await userEvent.selectOptions(backend(), 'web')
    await click('Save')
    expect(screen.getByRole('alert')).toHaveTextContent('Enter at least one hostname.')
    await type('^a.*$')
    await click('Save')
    expect(screen.getByRole('alert')).toHaveTextContent('Not a hostname: ^a.*$')
    expect(mocks.create).not.toHaveBeenCalled()
  })

  it('offers every condition and operator, and no value for "is present"', async () => {
    await show()
    await add()
    await click('Path or other condition')
    const options = (label: string) => within(screen.getByLabelText(label)).getAllByRole('option').map((o) => (o as HTMLOptionElement).value).sort()
    expect(options('Type')).toEqual(['cookie', 'hdr', 'host', 'path', 'src', 'url_param'])
    expect(options('Operator')).toEqual(['beg', 'dir', 'end', 'eq', 'found', 'len', 'reg', 'sub'])
    await userEvent.selectOptions(screen.getByLabelText('Operator'), 'is present')
    expect(screen.queryByLabelText('Value')).not.toBeInTheDocument()
    for (let i = 0; i < 4; i += 1) await click('Add condition')
    expect(screen.getAllByLabelText('Join')).toHaveLength(4)
    expect(screen.queryByRole('button', { name: 'Add condition' })).not.toBeInTheDocument()
  })
})

describe('existing rules', () => {
  const both = rule(1, 7, 'a.example', { conditions: [{ condition_type: 'host', operator: 'eq', value: 'www.a.example', join: 'or' }] })
  const path = rule(2, 8, '/api/', { condition_type: 'path', operator: 'beg', name: 'my api', conditions: [{ condition_type: 'hdr', condition_name: 'X-Tenant', operator: 'eq', value: 'acme', join: 'and' }] })

  it('read as sentences', async () => {
    await show([both, path])
    expect((await screen.findByText('www.a.example')).closest('td')).toHaveTextContent('Host is a.example or www.a.example')
    expect(screen.getByText('/api/').closest('td')).toHaveTextContent('Path starts with /api/ and Header X-Tenant is acme')
  })

  it('are edited in place, and only a chosen name is kept', async () => {
    await show([both, path])
    await screen.findByText('www.a.example')
    await userEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0])
    expect(screen.getByRole('button', { name: 'Also match www.a.example' })).toHaveAttribute('aria-pressed', 'true')
    await click('Remove a.example')
    await type('b.x.example{Enter}')
    await click('Save')
    expect(mocks.update).toHaveBeenLastCalledWith(1, expect.objectContaining({ value: 'b.x.example', conditions: [], name: null, priority: 1 }))

    await waitFor(() => expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument())
    await userEvent.click(screen.getAllByRole('button', { name: 'Edit' })[1])
    await click('Save')
    expect(mocks.update).toHaveBeenLastCalledWith(2, expect.objectContaining({ value: '/api/', name: 'my api' }))
  })

  it('can be copied to a new rule', async () => {
    await show([both, path])
    await screen.findByText('www.a.example')
    await userEvent.click(screen.getAllByRole('button', { name: 'Duplicate' })[1])
    await click('Save')
    expect(mocks.create).toHaveBeenCalledWith(expect.objectContaining({ value: '/api/', backend_id: 8, priority: 3 }))
    expect(mocks.create.mock.calls[0][0]).not.toHaveProperty('id')
  })

  it('are switched off in the table, and a failure is shown', async () => {
    await show([both])
    mocks.update.mockRejectedValueOnce({ response: { data: { detail: 'Read only' } } })
    await userEvent.click(await screen.findByRole('switch'))
    expect(mocks.update).toHaveBeenCalledWith(1, { enabled: false })
    await waitFor(() => expect(mocks.notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: 'Read only' })))
  })

  it('are only deleted after a yes', async () => {
    await show([both])
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
    await screen.findByText('www.a.example')
    await click('Delete')
    expect(mocks.remove).not.toHaveBeenCalled()
    mocks.remove.mockRejectedValueOnce({ response: { data: { detail: 'Still used' } } })
    await click('Delete')
    await waitFor(() => expect(mocks.notify).toHaveBeenCalledWith(expect.objectContaining({ message: 'Still used' })))
    confirm.mockRestore()
  })
})

describe('regular expressions', () => {
  const regex = (id: number, backend_id: number, name: string) => rule(id, backend_id, `^(www\\.)?${name}\\.example(:\\d+)?$`, { operator: 'reg' })

  it('become hostnames, with a look at the result first', async () => {
    await show([regex(1, 7, 'a'), regex(2, 8, 'b'), regex(3, 7, 'c')])
    await userEvent.click(await screen.findByRole('button', { name: 'Replace regex with hostnames' }))
    expect(screen.getByText('Rules: 3 → 2')).toBeInTheDocument()
    expect(mocks.update).not.toHaveBeenCalled()

    const order: string[] = []
    mocks.update.mockImplementation(async (id: number) => { order.push(`update ${id}`) })
    mocks.remove.mockImplementation(async (id: number) => { order.push(`remove ${id}`) })
    await click('Replace')
    await waitFor(() => expect(order).toEqual(['update 1', 'remove 3', 'update 2']))
    expect(mocks.update).toHaveBeenCalledWith(1, expect.objectContaining({ operator: 'eq', value: 'a.example', name: null }))
    expect(mocks.update.mock.calls[0][1].conditions.map((c: any) => c.value)).toEqual(['www.a.example', 'c.example', 'www.c.example'])
  })

  it('are not offered when there are none', async () => {
    await show([rule(1, 7, 'a.example')])
    await screen.findByText('a.example')
    expect(screen.queryByRole('button', { name: 'Replace regex with hostnames' })).not.toBeInTheDocument()
  })
})
