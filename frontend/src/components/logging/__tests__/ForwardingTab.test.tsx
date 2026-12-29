/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import ForwardingTab from '../ForwardingTab'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    vector: { pipeline: ok(), createSink: ok(), updateSink: ok(), removeSink: ok(), testSink: ok(), preview: ok(), validate: ok(), restart: ok() },
    getErrorDetail: () => 'the reason',
  }
})
const notify = vi.hoisted(() => vi.fn())
const changed = vi.hoisted(() => vi.fn())
vi.mock('../../../services/api', () => api)
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify }) }))
vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: changed }))

const MASK = '********'
const SEARCH = { id: 1, name: 'search', type: 'elasticsearch', source: 'corex', options: { endpoints: ['https://es:9200'], auth_strategy: 'basic', user: 'vector', password: MASK, buffer_type: 'memory' }, enabled: true }
const ARCHIVE = { id: 2, name: 'archive', type: 'aws_s3', source: 'waf', options: { bucket: 'logs', region: 'eu-central-1', access_key_id: MASK, secret_access_key: MASK }, enabled: false }

async function setup(sinks: object[] = [SEARCH, ARCHIVE], vector_status: object = { available: true, running: true }) {
  api.vector.pipeline.mockResolvedValue({ data: { sinks, vector_status } })
  render(<ForwardingTab />)
  await screen.findByRole('table')
}
const inRow = (name: string) => within(screen.getByText(name, { selector: 'td' }).closest('tr')!)
const dialog = () => within(screen.getByRole('dialog'))
const click = (name: string, place = within(document.body) as ReturnType<typeof within>) => userEvent.click(place.getByRole('button', { name }))
const set = (label: string, value: string) => fireEvent.change(dialog().getByLabelText(label), { target: { value } })
const choose = (label: string, option: string) => userEvent.selectOptions(dialog().getByLabelText(label), option)
const save = () => click('Save', dialog())

beforeEach(() => vi.clearAllMocks())
afterEach(() => vi.restoreAllMocks())

it('says what is sent where', async () => {
  await setup()
  expect(screen.getByText('search', { selector: 'td' }).closest('tr')).toHaveTextContent('searchElasticsearch / OpenSearchhttps://es:9200Requests')
  expect(screen.getByText('archive', { selector: 'td' }).closest('tr')).toHaveTextContent('archiveAmazon S3logsSecurity events')
  expect(screen.getByText('Running')).toBeInTheDocument()
  expect(screen.queryByText(/^Vector is not running/)).toBeNull()
})

it('warns if nothing is forwarded, but only if something should be', async () => {
  await setup([SEARCH], { available: true, running: false, error: 'container not running' })
  expect(screen.getByText(/^Vector is not running, so no logs/)).toHaveTextContent('container not running')
})
it('does not warn while no destination is on', async () => {
  await setup([ARCHIVE], { available: false, running: false, error: 'vector container not found' })
  expect(screen.getByText('Not found')).toBeInTheDocument()
  expect(screen.queryByText(/^Vector is not running/)).toBeNull()
})

it('switches one off and keeps all of its settings', async () => {
  await setup()
  await userEvent.click(inRow('search').getByRole('switch'))
  const { id, ...rest } = SEARCH
  expect(api.vector.updateSink).toHaveBeenCalledWith(id, { ...rest, enabled: false })
  await waitFor(() => expect(changed).toHaveBeenCalled())
})

it('says why one cannot be switched on', async () => {
  await setup()
  api.vector.updateSink.mockRejectedValueOnce(new Error())
  await userEvent.click(inRow('archive').getByRole('switch'))
  await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'error', title: 'archive', message: 'the reason' }))
})

it.each([
  // The server refuses the first one, too, but takes the second one.
  [{ bucket: 'logs' }, '“Region” is missing.'],
  [{ ...ARCHIVE.options, secret_access_key: undefined }, '“Secret access key” is missing.'],
])('does not switch on one that is not complete: %o', async (options, message) => {
  await setup([{ ...ARCHIVE, options }, { ...SEARCH, options: {} }])
  await userEvent.click(inRow('archive').getByRole('switch'))
  expect(notify).toHaveBeenCalledWith({ type: 'error', title: 'archive', message })
  expect(api.vector.updateSink).not.toHaveBeenCalled()
  // Switching off always works.
  await userEvent.click(inRow('search').getByRole('switch'))
  expect(api.vector.updateSink).toHaveBeenCalledWith(1, expect.objectContaining({ enabled: false }))
})

it('asks before it deletes one', async () => {
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
  await setup()
  await click('Delete', inRow('search'))
  expect(confirm).toHaveBeenCalledWith('Delete “search”? No more logs are sent there after the next Apply.')
  expect(api.vector.removeSink).not.toHaveBeenCalled()
  confirm.mockReturnValue(true)
  await click('Delete', inRow('search'))
  expect(api.vector.removeSink).toHaveBeenCalledWith(1)
})

it('checks one that is stored', async () => {
  await setup()
  api.vector.testSink.mockResolvedValueOnce({ data: { ok: false, output: 'connection refused' } })
  await click('Check', inRow('search'))
  expect(await screen.findByText('connection refused')).toBeInTheDocument()
  expect(screen.getByRole('status')).toHaveTextContent('Check failed')
  expect(api.vector.testSink).toHaveBeenCalledWith({ sink_id: 1, name: 'search', type: 'elasticsearch', source: 'corex', options: SEARCH.options })
})

it('checks and shows the configuration, and restarts Vector', async () => {
  await setup()
  api.vector.validate.mockResolvedValueOnce({ data: { valid: true, output: 'Validated' } })
  await click('Check running configuration')
  expect(await screen.findByText('Vector found no problem')).toBeInTheDocument()
  api.vector.preview.mockResolvedValueOnce({ data: { config: '[sinks.search_corex]' } })
  await click('Show configuration')
  expect(await screen.findByText('[sinks.search_corex]')).toBeInTheDocument()
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
  await click('Restart Vector')
  expect(api.vector.restart).not.toHaveBeenCalled()
  confirm.mockReturnValue(true)
  await click('Restart Vector')
  await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'success', title: 'Restart Vector', message: 'Vector was restarted.' }))
})

describe('the dialog', () => {
  it('asks for what is missing, and saves what was entered', async () => {
    await setup([])
    expect(screen.getByText('The logs are not sent anywhere yet.')).toBeInTheDocument()
    await click('Add destination')
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent('“Name” is missing.')
    set('Name', 'hook')
    await choose('Destination', 'HTTP')
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent('“Address” is missing.')
    set('Address', 'logs.example')
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent('“Address” has to start with http:// or https://.')
    set('Address', 'https://logs.example')
    expect(dialog().queryByLabelText('Token')).toBeNull()
    await choose('Sign-in', 'Token')
    set('Token', 'abc')
    await choose('Logs', 'Security events')
    await save()
    expect(api.vector.createSink).toHaveBeenCalledWith({ name: 'hook', type: 'http', source: 'waf', options: { uri: 'https://logs.example', auth_strategy: 'bearer', token: 'abc' }, enabled: true })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('keeps secrets that are not touched, and settings it does not know', async () => {
    await setup()
    await click('Edit', inRow('search'))
    expect(dialog().getByLabelText('Password')).toHaveValue('')
    expect(dialog().getByLabelText('Password')).toHaveAttribute('placeholder', 'Stored. Leave empty to keep it.')
    expect(dialog().getByText('buffer_type')).toBeInTheDocument()
    set('Password', 'new')
    set('Password', '')
    set('Name', 'search 2')
    await save()
    expect(api.vector.updateSink).toHaveBeenCalledWith(1, { name: 'search 2', type: 'elasticsearch', source: 'corex', options: SEARCH.options, enabled: true })
  })

  it('takes stored keys away only if asked to', async () => {
    await setup()
    await click('Edit', inRow('archive'))
    await click('Remove: Access key ID', dialog())
    await click('Remove: Secret access key', dialog())
    await save()
    expect(api.vector.updateSink).toHaveBeenCalledWith(2, expect.objectContaining({ options: { bucket: 'logs', region: 'eu-central-1' } }))
  })

  it('loses nothing by a look at another type', async () => {
    await setup()
    await click('Edit', inRow('search'))
    await choose('Destination', 'Splunk')
    expect(dialog().getByLabelText('Address')).toHaveValue('')
    await choose('Destination', 'Elasticsearch / OpenSearch')
    expect(dialog().getByLabelText('Addresses')).toHaveValue('https://es:9200')
  })

  it('refuses a name that is taken', async () => {
    await setup()
    await click('Edit', inRow('search'))
    set('Name', 'archive')
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent(/^Another destination has this name/)
    expect(api.vector.updateSink).not.toHaveBeenCalled()
  })

  it('checks what is entered, not what is stored', async () => {
    await setup()
    await click('Edit', inRow('search'))
    set('Addresses', 'nowhere')
    await click('Check', dialog())
    expect(dialog().getByRole('status')).toHaveTextContent('“Addresses” has to start with http:// or https://.')
    expect(api.vector.testSink).not.toHaveBeenCalled()
    set('Addresses', 'https://new:9200')
    expect(dialog().queryByRole('status')).toBeNull()
    api.vector.testSink.mockResolvedValueOnce({ data: { ok: true, output: '' } })
    await click('Check', dialog())
    expect(await dialog().findByText('Vector found no problem')).toBeInTheDocument()
    expect(api.vector.testSink).toHaveBeenCalledWith({ name: 'search', type: 'elasticsearch', source: 'corex', sink_id: 1, options: { ...SEARCH.options, endpoints: ['https://new:9200'] } })
  })

  it('stays open and says why if saving fails', async () => {
    await setup()
    await click('Edit', inRow('search'))
    api.vector.updateSink.mockRejectedValueOnce(new Error())
    await save()
    expect(await dialog().findByRole('alert')).toHaveTextContent('the reason')
  })
})
