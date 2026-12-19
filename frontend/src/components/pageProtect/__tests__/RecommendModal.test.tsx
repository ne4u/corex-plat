/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

const { recommendReview } = vi.hoisted(() => ({ recommendReview: vi.fn() }))

vi.mock('../../../services/api', () => ({
  pageProtect: { recommendReview },
  getErrorDetail: (e: { response?: { data?: { detail?: string } } }) => e?.response?.data?.detail || 'error',
}))

import RecommendModal from '../RecommendModal'
import {
  PolicySuggestion,
  RecommendResponse,
  addOrigin,
  applySuggestion,
  mergeDirectives,
  originOf,
} from '../policyRecommend'

const src = (origin: string, extra: Partial<RecommendResponse['sources'][string][number]> = {}) => ({
  origin,
  occurrence_count: 3,
  distinct_ips: 3,
  sample_url: `${origin}/a.js`,
  evidence: ['csp'],
  flags: [],
  category: null,
  risk_level: null,
  ...extra,
})

const DATA: RecommendResponse = {
  directives: {
    'default-src': ["'self'"],
    'script-src': ["'self'", 'https://cdn.jsdelivr.net', 'https://one.example'],
  },
  warnings: ['1 origin(s) were held back from this policy for review: https://polyfill.io.'],
  sources: {
    'script-src': [src('https://cdn.jsdelivr.net'), src('https://one.example', { distinct_ips: 1, flags: ['single_client'] })],
  },
  held_back: [
    {
      directive: 'script-src',
      origin: 'https://polyfill.io',
      reasons: ['known_bad'],
      occurrence_count: 2,
      sample_url: 'https://polyfill.io/v3/polyfill.min.js',
      category: 'suspicious',
      risk_level: null,
    },
  ],
  summary: {
    scripts_analyzed: 3,
    reports_analyzed: 10,
    baseline_start: '',
    baseline_end: '',
    directives_count: 2,
    backend_filter: null,
    held_back_count: 1,
  },
}

const sg = (id: string, extra: Partial<PolicySuggestion>): PolicySuggestion => ({
  id,
  kind: 'note',
  directive: 'script-src',
  source: null,
  replacement: null,
  values: [],
  reason: 'because',
  severity: 'info',
  effect: 'none',
  observed: null,
  creates_directive: false,
  ...extra,
})

const REVIEW = {
  summary: 'Two origins look unnecessary.',
  rejected: 2,
  provider: 'xai',
  model: 'grok-test',
  suggestions: [
    sg('s1', { kind: 'remove_source', source: 'https://one.example', effect: 'tightens', severity: 'high', reason: 'Single client' }),
    sg('s2', {
      kind: 'narrow_source',
      source: 'https://cdn.jsdelivr.net',
      replacement: 'https://cdn.jsdelivr.net/npm/swiper@11/',
      effect: 'tightens',
    }),
    sg('s3', { kind: 'add_source', directive: 'connect-src', source: 'https://never.example', effect: 'loosens', observed: false, creates_directive: true }),
    sg('s4', { kind: 'note', reason: 'Use nonces for inline GTM.' }),
  ],
}

function renderModal(props: Partial<React.ComponentProps<typeof RecommendModal>> = {}) {
  const onApply = vi.fn()
  render(
    <RecommendModal open data={DATA} backendIds={[]} hasExisting={false} onClose={vi.fn()} onApply={onApply} {...props} />,
  )
  return onApply
}

const preview = () => screen.getByTestId('recommend-preview')

describe('policyRecommend helpers', () => {
  const draft = { 'default-src': ["'self'", 'https://d.example'], 'script-src': ["'self'", 'https://a.example'] }

  it('applies each suggestion kind', () => {
    expect(applySuggestion(draft, sg('1', { kind: 'remove_source', source: 'https://a.example' }))['script-src']).toEqual(["'self'"])
    expect(
      applySuggestion(draft, sg('1', { kind: 'narrow_source', source: 'https://a.example', replacement: 'https://a.example/v1/' }))[
        'script-src'
      ],
    ).toEqual(["'self'", 'https://a.example/v1/'])
    expect(applySuggestion(draft, sg('1', { kind: 'add_source', directive: 'img-src', source: 'https://i.example' }))['img-src']).toEqual([
      "'self'",
      'https://d.example',
      'https://i.example',
    ])
    expect(applySuggestion(draft, sg('1', { kind: 'add_directive', directive: 'frame-ancestors', values: ["'self'"] }))['frame-ancestors']).toEqual(["'self'"])
    expect(applySuggestion(draft, sg('1', { kind: 'note' }))).toEqual(draft)
    expect(draft['script-src']).toEqual(["'self'", 'https://a.example'])
  })

  it('merges without duplicates and drops a conflicting none', () => {
    expect(
      mergeDirectives({ 'script-src': ["'self'", 'https://keep.example'], 'object-src': ["'none'"] }, {
        'script-src': ["'self'", 'https://new.example'],
        'object-src': ['https://flash.example'],
      }),
    ).toEqual({ 'script-src': ["'self'", 'https://keep.example', 'https://new.example'], 'object-src': ['https://flash.example'] })
  })

  it('adds a held-back origin once', () => {
    const once = addOrigin(draft, 'script-src', 'https://b.example')
    expect(addOrigin(once, 'script-src', 'https://b.example')).toBe(once)
  })

  it('derives origins from URLs', () => {
    expect(originOf('https://cdn.example.com/assets/App-BQ1GWyz6.js?v=1')).toBe('https://cdn.example.com')
    expect(originOf('wss://rt.example.com:8443/s')).toBe('wss://rt.example.com:8443')
    expect(originOf('chrome-extension://abc/x.js')).toBeNull()
    expect(originOf('not a url')).toBeNull()
  })
})

describe('RecommendModal', () => {
  beforeEach(() => vi.clearAllMocks())

  it('shows held-back origins with their reason and lets you add one back', async () => {
    const user = userEvent.setup()
    renderModal()
    const held = screen.getByTestId('held-back')
    expect(within(held).getByText('https://polyfill.io')).toBeInTheDocument()
    expect(within(held).getByText('Known bad domain')).toBeInTheDocument()
    expect(preview()).not.toHaveTextContent('polyfill.io')
    await user.click(screen.getByRole('button', { name: 'Add https://polyfill.io back to the policy' }))
    expect(preview()).toHaveTextContent('https://polyfill.io')
    await user.click(screen.getByRole('button', { name: /Reset changes/ }))
    expect(preview()).not.toHaveTextContent('polyfill.io')
  })

  it('shows per-origin flags', () => {
    renderModal()
    const row = screen.getByText('https://one.example').closest('tr') as HTMLElement
    expect(within(row).getByText('One client')).toBeInTheDocument()
  })

  it('runs an AI review on the current draft and applies accepted suggestions', async () => {
    recommendReview.mockResolvedValue({ data: REVIEW })
    const user = userEvent.setup()
    const onApply = renderModal({ backendIds: [4] })
    await user.click(screen.getByRole('button', { name: 'Review with AI' }))
    await waitFor(() =>
      expect(recommendReview).toHaveBeenCalledWith({ directives: DATA.directives, backend_ids: [4] }),
    )
    expect(await screen.findByText('Two origins look unnecessary.')).toBeInTheDocument()
    expect(screen.getByText(/2 unsafe suggestions were discarded/)).toBeInTheDocument()
    expect(screen.getByText('Remove https://one.example from script-src')).toBeInTheDocument()

    const loosening = screen.getByTestId('suggestion-s3')
    expect(within(loosening).getByText('Not observed on your site')).toBeInTheDocument()
    expect(within(loosening).getByRole('button', { name: 'Apply (loosens policy)' })).toBeInTheDocument()
    expect(within(screen.getByTestId('suggestion-s4')).queryByRole('button')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Apply all 2 tightening suggestions' }))
    expect(preview()).toHaveTextContent("script-src 'self' https://cdn.jsdelivr.net/npm/swiper@11/")
    expect(preview()).not.toHaveTextContent('one.example')
    expect(within(screen.getByTestId('suggestion-s1')).getByRole('button', { name: /Applied/ })).toBeDisabled()
    expect(preview()).not.toHaveTextContent('never.example')

    await user.click(screen.getByRole('button', { name: 'Apply to form' }))
    expect(onApply).toHaveBeenCalledWith(
      { 'default-src': ["'self'"], 'script-src': ["'self'", 'https://cdn.jsdelivr.net/npm/swiper@11/'] },
      'replace',
    )
  })

  it('reviews the edited draft, not the original recommendation', async () => {
    recommendReview.mockResolvedValue({ data: { ...REVIEW, suggestions: [] } })
    const user = userEvent.setup()
    renderModal()
    await user.click(screen.getByRole('button', { name: 'Add https://polyfill.io back to the policy' }))
    await user.click(screen.getByRole('button', { name: 'Review with AI' }))
    await waitFor(() => expect(recommendReview).toHaveBeenCalled())
    expect(recommendReview.mock.calls[0][0].directives['script-src']).toContain('https://polyfill.io')
    expect(await screen.findByText('No suggestions.')).toBeInTheDocument()
  })

  it('shows the error when no AI key is configured', async () => {
    recommendReview.mockRejectedValue({ response: { data: { detail: 'No AI key is configured.' } } })
    const user = userEvent.setup()
    renderModal()
    await user.click(screen.getByRole('button', { name: 'Review with AI' }))
    expect(await screen.findByText('No AI key is configured.')).toBeInTheDocument()
  })

  it('offers replace or merge when the form already has directives', async () => {
    const user = userEvent.setup()
    const onApply = renderModal({ hasExisting: true })
    expect(screen.queryByRole('button', { name: 'Apply to form' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Merge into current/ }))
    expect(onApply).toHaveBeenCalledWith(DATA.directives, 'merge')
    await user.click(screen.getByRole('button', { name: 'Replace current directives' }))
    expect(onApply).toHaveBeenLastCalledWith(DATA.directives, 'replace')
  })
})
