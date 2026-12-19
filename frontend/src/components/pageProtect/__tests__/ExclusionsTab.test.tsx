/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

const { exclApi, addNotification } = vi.hoisted(() => ({
  addNotification: vi.fn(),
  exclApi: {
    list: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    remove: vi.fn(),
    test: vi.fn(),
    purge: vi.fn(),
  },
}))

vi.mock('../../../services/api', () => ({
  pageProtect: { exclusions: exclApi },
  getErrorDetail: (e: { response?: { data?: { detail?: string } } }) => e?.response?.data?.detail || 'error',
}))

vi.mock('../../../contexts/NotificationContext', () => ({
  useNotifications: () => ({ addNotification }),
}))

import ExclusionsTab from '../ExclusionsTab'

const base = { note: null, created_by: null, created_at: null, updated_at: null, enabled: true, resource_type: null }
const ads = { ...base, id: 1, match_type: 'domain', pattern: 'ads.example.net', action: 'drop', matching_scripts: 4 }
const maps = { ...base, id: 2, match_type: 'ends_with', pattern: '.map', action: 'ignore', matching_scripts: 0 }

const rowFor = (pattern: string) => screen.getByText(pattern).closest('tr') as HTMLElement

describe('ExclusionsTab', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    exclApi.list.mockResolvedValue({ data: [ads, maps] })
  })

  it('lists rules with their action and how many existing assets they match', async () => {
    render(<ExclusionsTab />)
    await screen.findByText('ads.example.net')
    expect(within(rowFor('ads.example.net')).getByText('Drop')).toBeInTheDocument()
    expect(within(rowFor('ads.example.net')).getByText('4 assets')).toBeInTheDocument()
    expect(within(rowFor('.map')).getByText('Ignore')).toBeInTheDocument()
    expect(screen.getByText(/2 rules/)).toBeInTheDocument()
  })

  it('creates a rule with the chosen match type, resource type and action', async () => {
    exclApi.create.mockResolvedValue({ data: { ...ads, id: 3 } })
    const user = userEvent.setup()
    render(<ExclusionsTab />)
    await screen.findByText('ads.example.net')
    await user.click(screen.getByRole('button', { name: /Add exclusion/ }))
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.selectOptions(screen.getByLabelText('Match'), 'starts_with')
    await user.type(screen.getByLabelText('Pattern'), ' https://cdn.example.com/v1/ ')
    await user.selectOptions(screen.getByLabelText('Resource type'), 'script')
    await user.selectOptions(screen.getByLabelText('Action'), 'ignore')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(exclApi.create).toHaveBeenCalledWith({
        match_type: 'starts_with',
        pattern: 'https://cdn.example.com/v1/',
        resource_type: 'script',
        action: 'ignore',
        note: null,
      }),
    )
    await waitFor(() => expect(exclApi.list).toHaveBeenCalledTimes(2))
  })

  it('shows the server validation message when a rule is rejected', async () => {
    exclApi.create.mockRejectedValue({ response: { data: { detail: 'That pattern would match every URL' } } })
    const user = userEvent.setup()
    render(<ExclusionsTab />)
    await screen.findByText('ads.example.net')
    await user.click(screen.getByRole('button', { name: /Add exclusion/ }))
    await user.type(screen.getByLabelText('Pattern'), 'https://')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(addNotification).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'error', message: 'That pattern would match every URL' }),
      ),
    )
  })

  it('toggles, edits and deletes a rule', async () => {
    exclApi.update.mockResolvedValue({ data: ads })
    exclApi.remove.mockResolvedValue({ data: { status: 'deleted' } })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const user = userEvent.setup()
    render(<ExclusionsTab />)
    await screen.findByText('ads.example.net')
    await user.click(screen.getByLabelText('Enable exclusion ads.example.net'))
    await waitFor(() => expect(exclApi.update).toHaveBeenCalledWith(1, { enabled: false }))

    await user.click(within(rowFor('.map')).getByRole('button', { name: 'Edit' }))
    expect(screen.getByLabelText('Pattern')).toHaveValue('.map')
    await user.selectOptions(screen.getByLabelText('Action'), 'drop')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(exclApi.update).toHaveBeenCalledWith(2, {
        match_type: 'ends_with',
        pattern: '.map',
        resource_type: null,
        action: 'drop',
        note: null,
      }),
    )

    await user.click(within(rowFor('ads.example.net')).getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(exclApi.remove).toHaveBeenCalledWith(1))
  })

  it('reports whether a URL would be excluded', async () => {
    exclApi.test
      .mockResolvedValueOnce({ data: { excluded: true, rule: ads } })
      .mockResolvedValueOnce({ data: { excluded: false, rule: null } })
    const user = userEvent.setup()
    render(<ExclusionsTab />)
    await screen.findByText('ads.example.net')
    await user.type(screen.getByLabelText('Test a URL'), 'https://x.ads.example.net/a.js')
    await user.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByTestId('exclusion-test-result')).toHaveTextContent(
      'Excluded by Domain (and subdomains) "ads.example.net" (Drop).',
    )
    await user.click(screen.getByRole('button', { name: 'Test' }))
    await waitFor(() => expect(screen.getByTestId('exclusion-test-result')).toHaveTextContent('Not excluded'))
  })

  it('previews applying exclusions to existing assets before doing it', async () => {
    exclApi.purge
      .mockResolvedValueOnce({
        data: {
          dry_run: true,
          matched: 5,
          removed: 4,
          ignored: 1,
          kept_manual: 1,
          with_change_alerts: 2,
          examples: ['https://ads.example.net/a.js'],
        },
      })
      .mockResolvedValueOnce({ data: { dry_run: false, matched: 5, removed: 4, ignored: 1 } })
    const user = userEvent.setup()
    render(<ExclusionsTab />)
    await screen.findByText('ads.example.net')
    await user.click(screen.getByRole('button', { name: 'Apply to existing' }))
    const preview = await screen.findByTestId('exclusion-purge-preview')
    expect(preview).toHaveTextContent('4 asset(s) would be removed and 1 marked ignored.')
    expect(preview).toHaveTextContent('2 of them have an unreviewed change alert.')
    expect(preview).toHaveTextContent('1 manually added asset(s) will be kept.')
    expect(exclApi.purge).toHaveBeenCalledWith(true)

    await user.click(within(preview).getByRole('button', { name: 'Apply now' }))
    await waitFor(() => expect(exclApi.purge).toHaveBeenLastCalledWith(false))
    await waitFor(() =>
      expect(addNotification).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'success', message: 'Removed 4 and ignored 1 asset(s).' }),
      ),
    )
    expect(screen.queryByTestId('exclusion-purge-preview')).not.toBeInTheDocument()
  })

  it('says so when nothing existing matches', async () => {
    exclApi.purge.mockResolvedValue({
      data: { dry_run: true, matched: 0, removed: 0, ignored: 0, kept_manual: 0, with_change_alerts: 0, examples: [] },
    })
    const user = userEvent.setup()
    render(<ExclusionsTab />)
    await screen.findByText('ads.example.net')
    await user.click(screen.getByRole('button', { name: 'Apply to existing' }))
    const preview = await screen.findByTestId('exclusion-purge-preview')
    expect(preview).toHaveTextContent('No existing assets match your exclusions.')
    expect(within(preview).queryByRole('button', { name: 'Apply now' })).not.toBeInTheDocument()
  })
})
