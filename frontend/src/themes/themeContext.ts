import { createContext } from 'react'
import { defaultTheme, themes as builtinThemes, Theme } from './themeDefinitions'

export interface ThemeContextType {
  theme: string
  setTheme: (theme: string) => void
  /** All themes: built-in + custom. */
  allThemes: Record<string, Theme>
  /** Custom themes only (user-created). */
  customThemes: Record<string, Theme>
  /** Save or update a custom theme.  Also sets it as active. */
  saveCustomTheme: (theme: Theme) => void
  /** Delete a custom theme by name.  Falls back to default if it was active. */
  deleteCustomTheme: (name: string) => void
  /** Check whether a theme name is a built-in (non-deletable) theme. */
  isBuiltinTheme: (name: string) => boolean
  /** Re-fetch theme + custom themes from the backend.  Called on mount and
   *  after login, since the initial mount may run before a token exists
   *  (e.g. Safari/ITP evicts localStorage, so the first load 401s silently). */
  refreshPreferences: () => void
}

export const ThemeContext = createContext<ThemeContextType>({
  theme: defaultTheme,
  setTheme: () => {},
  allThemes: builtinThemes,
  customThemes: {},
  saveCustomTheme: () => {},
  deleteCustomTheme: () => {},
  isBuiltinTheme: () => true,
  refreshPreferences: () => {},
})
