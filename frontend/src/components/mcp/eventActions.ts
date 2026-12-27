type Variant = 'success' | 'error' | 'warning' | 'default' | 'info'

/** Every event action that the gateway writes (mcp-gateway-rs, protocol.rs),
 *  with its badge color. `policy_denied` and `upstream_error` are statuses, not
 *  actions. A redaction or an upstream error has the action `allow`. */
export const EVENT_ACTIONS: Record<string, Variant> = {
  allow: 'success',
  deny: 'error',
  dlp_blocked: 'error',
  guardrail_blocked: 'error',
  blocked: 'error',
  rate_limited: 'warning',
  ip_rate_limited: 'warning',
  approval_pending: 'warning',
  auth_failed: 'error',
  invalid_origin: 'error',
  gateway_disabled: 'error',
  invalid_request: 'error',
  error: 'error',
  notification: 'info',
}

/** Translation key of an action. Pass the action as `defaultValue`, for one
 *  that this list does not have. */
export const eventActionKey = (action: string) => `pages:mcpGateway.events.actions.${action}`
