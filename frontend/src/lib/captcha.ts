export const PROVIDERS = ['cap', 'recaptcha', 'turnstile'] as const
export type Provider = (typeof PROVIDERS)[number]

export interface CaptchaSettings {
  captcha_provider: Provider
  captcha_valid_seconds: number
  cap_site_key: string | null
  cap_secret_configured: boolean
  cap_service_url: string
  /** "service" stands for the files that Cap serves itself. */
  cap_widget_source: 'cdn' | 'service'
  cap_widget_cdn_url: string
  cap_widget_wasm_url: string
  recaptcha_site_key: string | null
  recaptcha_secret_configured: boolean
  recaptcha_version: string
  recaptcha_min_score: number
  turnstile_site_key: string | null
  turnstile_secret_configured: boolean
  challenge_url: string
  proxy_path: string
}

/** A site key of Cap. */
export interface CapKey {
  siteKey: string
  name?: string
  /** In milliseconds. */
  created?: number
}

/** What Cap says about the files of its widget. */
export interface CapAssets {
  available: boolean
  /** Cap serves them itself. */
  enabled: boolean
  widget_version: string | null
  /** The challenge page loads files that are too old for this Cap. */
  outdated: boolean
  /** The settings to save against that. */
  newer_urls: Partial<Pick<CaptchaSettings, 'cap_widget_cdn_url' | 'cap_widget_wasm_url'>>
}

export const capName = (key: CapKey) => key.name || key.siteKey

/** The site key that challenges are made with. Without its secret, it is of no use. */
export const siteKeyOf = (settings: CaptchaSettings, provider: Provider) =>
  (settings[`${provider}_secret_configured`] && settings[`${provider}_site_key`]) || ''

/** Whether a challenge can be shown and checked, as far as that is known. Keys are null while Cap does not tell. */
export function isReady(settings: CaptchaSettings, provider: Provider, keys: CapKey[] | null) {
  const siteKey = siteKeyOf(settings, provider)
  return !!siteKey && (provider !== 'cap' || !keys || keys.some((key) => key.siteKey === siteKey))
}

/** The settings as fields of a form, under their names in the API. Secrets are never shown: empty keeps the saved one. */
export function draftOf(settings: CaptchaSettings) {
  return {
    captcha_provider: settings.captcha_provider,
    captcha_valid_seconds: settings.captcha_valid_seconds,
    cap_site_key: siteKeyOf(settings, 'cap'),
    cap_secret: '',
    cap_widget_source: settings.cap_widget_source,
    cap_widget_cdn_url: settings.cap_widget_cdn_url,
    cap_widget_wasm_url: settings.cap_widget_wasm_url,
    recaptcha_site_key: settings.recaptcha_site_key ?? '',
    recaptcha_secret: '',
    recaptcha_version: settings.recaptcha_version,
    recaptcha_min_score: settings.recaptcha_min_score,
    turnstile_site_key: settings.turnstile_site_key ?? '',
    turnstile_secret: '',
  }
}

export type Draft = ReturnType<typeof draftOf>

/**
 * Only what differs. Defaults that nobody touched are not saved, so they can still change with an update. What was typed
 * for a provider that is out of sight again does not count. Native means that the fields of Cap are shown.
 */
export const changesOf = (draft: Draft, saved: Draft, native: boolean): Partial<Draft> =>
  Object.fromEntries(Object.entries(draft).filter(([name, value]) => value !== saved[name as keyof Draft]
    && PROVIDERS.every((one) => !name.startsWith(`${one}_`) || (one === 'cap' ? native : one === draft.captcha_provider))))

/**
 * What keeps the draft from being saved. Challenges would fail with a provider that has no keys, so nobody can switch to
 * one. By hand means that the key of Cap was typed in, with its secret.
 */
export function problemOf(draft: Draft, settings: CaptchaSettings, native: boolean, byHand: boolean) {
  const provider = draft.captcha_provider
  if (provider !== 'cap') {
    if (!draft[`${provider}_site_key`]) return 'siteKey'
    if (!draft[`${provider}_secret`] && !settings[`${provider}_secret_configured`]) return 'secret'
  }
  if (native && byHand) {
    if (draft.cap_secret && !draft.cap_site_key) return 'siteKey'
    if (draft.cap_site_key && draft.cap_site_key !== siteKeyOf(settings, 'cap') && !draft.cap_secret) return 'newSecret'
  }
  return provider === 'cap' && provider !== settings.captcha_provider && !draft.cap_site_key ? 'noKey' : null
}
