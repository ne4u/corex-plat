/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { vi } from 'vitest'

const { rewriteList, saveRewrite, saveRedirect } = vi.hoisted(() => ({
  rewriteList: vi.fn(),
  saveRewrite: vi.fn(),
  saveRedirect: vi.fn(),
}))

vi.mock('../../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/api')>()
  const empty = async () => ({ data: [] })
  return {
    ...actual,
    redirects: { ...actual.redirects, list: empty, create: saveRedirect },
    rewrites: { ...actual.rewrites, list: rewriteList, update: saveRewrite },
    listeners: { ...actual.listeners, list: empty },
    errorPages: { ...actual.errorPages, list: empty },
  }
})

import Redirects from '../Redirects'

const refused = (detail: string) =>
  new AxiosError('Request failed', undefined, undefined, undefined, { status: 400, data: { detail } } as AxiosResponse)

const rule = {
  id: 1, name: 'old', listener_ids: [], host_match: null, source_regex: '^/', target: '/x%[rand]', type: 'path',
  priority: 0, target_error: '%[rand]: this HAProxy expression does not work with Angie.',
}

const dialog = (title: string) => screen.getByRole('heading', { name: title }).closest('.fixed') as HTMLElement

beforeEach(() => {
  vi.clearAllMocks()
  rewriteList.mockResolvedValue({ data: [rule, { ...rule, id: 2, name: 'fine', target: '/x$uri', target_error: null }] })
})

it('marks a saved target that does not work', async () => {
  render(<Redirects />)
  const old = (await screen.findByText('old')).closest('tr')!
  expect(within(old).getByText(/%\[rand\]: this HAProxy expression does not work/)).toBeInTheDocument()
  expect(screen.getAllByText(/this HAProxy expression/)).toHaveLength(1)
})

it('says why a rewrite cannot be saved, and keeps what was entered', async () => {
  saveRewrite.mockRejectedValueOnce(refused('%[rand]: no.')).mockResolvedValueOnce({ data: {} })
  render(<Redirects />)
  const old = (await screen.findByText('old')).closest('tr')!
  await userEvent.click(within(old).getByRole('button', { name: 'Edit' }))
  const form = within(dialog('Edit Rewrite'))
  await userEvent.click(form.getByRole('button', { name: 'Save' }))
  expect(await form.findByRole('alert')).toHaveTextContent('%[rand]: no.')
  expect(form.getByDisplayValue('/x%[rand]')).toBeInTheDocument()

  await userEvent.click(form.getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(screen.queryByRole('heading', { name: 'Edit Rewrite' })).not.toBeInTheDocument())
  expect(saveRewrite).toHaveBeenCalledTimes(2)
})

it('says why a redirect cannot be saved, and forgets it when the dialog opens again', async () => {
  saveRedirect.mockRejectedValue(refused('%[rand]: no.'))
  render(<Redirects />)
  await userEvent.click(await screen.findByRole('button', { name: 'Add Redirect' }))
  const form = within(dialog('Add Redirect'))
  await userEvent.click(form.getByRole('button', { name: 'Save' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('%[rand]: no.')
  // The X in the corner, which has no name.
  await userEvent.click(form.getAllByRole('button')[0])
  await userEvent.click(screen.getByRole('button', { name: 'Add Rewrite' }))
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
})
