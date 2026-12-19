import type { ChatToolCall } from '../../services/api'

/** Unwrap the call_tool meta-tool so cards show the real coreX tool. */
export function displayToolCall(tc: ChatToolCall): { tool: string; args: Record<string, unknown> } {
  if (tc.name === 'call_tool') {
    const inner = tc.arguments as { name?: unknown; arguments?: unknown }
    return {
      tool: typeof inner.name === 'string' ? inner.name : tc.name,
      args: (inner.arguments as Record<string, unknown>) || {},
    }
  }
  return { tool: tc.name, args: tc.arguments || {} }
}

export function stripResultHeader(content: string): string {
  return content.replace(/^\[coreX tool result:[^\n]*\]\n/, '')
}
