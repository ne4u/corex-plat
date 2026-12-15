import { createContext, useContext } from 'react'
import { DEFAULT_LANGUAGE, LANGUAGES, LanguageMeta } from '../i18n/languages'

export interface LanguageContextType {
  language: string
  setLanguage: (code: string) => void
  dir: 'ltr' | 'rtl'
  languages: LanguageMeta[]
}

export const LanguageContext = createContext<LanguageContextType>({
  language: DEFAULT_LANGUAGE,
  setLanguage: () => {},
  dir: 'ltr',
  languages: LANGUAGES,
})

export function useLanguage() {
  const ctx = useContext(LanguageContext)
  if (!ctx) {
    throw new Error('useLanguage must be used within a LanguageProvider')
  }
  return ctx
}
