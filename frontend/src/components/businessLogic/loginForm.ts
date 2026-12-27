import { LogicLogin, parseStatuses, scopeOf } from './model'

export const toLoginForm = (l?: LogicLogin) => ({
  name: l?.name || '',
  enabled: l?.enabled ?? true,
  path: l?.path || '',
  methods: l ? l.methods || [] : ['POST'],
  conditions: l?.conditions || [],
  username_field: l?.username_field || '',
  session_cookie: l?.session_cookie || '',
  success_statuses: (l?.success_statuses || [302, 303]).join(', '),
  success_location: l?.success_location || '',
  remember_seconds: l?.remember_seconds || 86400,
  listener_ids: scopeOf(l?.listener_ids),
  backend_ids: scopeOf(l?.backend_ids),
})
export type LoginForm = ReturnType<typeof toLoginForm>

export const toLoginPayload = (f: LoginForm) => ({
  ...f,
  username_field: f.username_field.trim() || null,
  success_location: f.success_location.trim() || null,
  success_statuses: parseStatuses(f.success_statuses),
  listener_ids: f.listener_ids ?? [],
  backend_ids: f.backend_ids ?? [],
})
export type LoginPayload = ReturnType<typeof toLoginPayload>
