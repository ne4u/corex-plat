import { useTranslation } from 'react-i18next'
import { BLOCKED_KEYWORDS } from './violations'

/** Plain-language names for CSP directives and for what a report names instead of a URL. */
export function useCspLabels() {
  const { t } = useTranslation('pages')
  return {
    /** Empty for a directive without a description. */
    directiveLabel: (directive: string) => t(`pageProtect.directives.${directive}`, { defaultValue: '' }),
    /** Null when `blocked` is a URL. */
    keywordLabel: (blocked: string) =>
      (BLOCKED_KEYWORDS as readonly string[]).includes(blocked) ? t(`pageProtect.blocked.${blocked}`) : null,
  }
}
