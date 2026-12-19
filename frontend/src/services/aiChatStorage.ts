const PREFIX = 'corex-ai-chat-'

export const chatHistoryKey = (user: string) => `${PREFIX}history:${user}`
export const chatPendingKey = (user: string) => `${PREFIX}pending:${user}`
export const chatModelKey = (provider: string) => `${PREFIX}model:${provider}`

// The transcript can contain tool output, so it must not outlive the session.
export function clearAiChatStorage() {
  for (let i = sessionStorage.length - 1; i >= 0; i--) {
    const key = sessionStorage.key(i)
    if (key?.startsWith(PREFIX)) sessionStorage.removeItem(key)
  }
}
