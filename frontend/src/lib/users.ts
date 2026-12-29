export const ROLES = ['admin', 'operator', 'viewer'] as const

export interface User {
  id: number
  username: string
  role: string
  is_admin: boolean
  totp_enabled?: boolean
  email?: string | null
  first_name?: string | null
  last_name?: string | null
  organization?: string | null
  last_login_at?: string | null
}
