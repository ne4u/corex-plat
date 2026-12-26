import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Bot, X, Send, Square, Trash2, Wrench, ChevronDown, ChevronRight, ShieldAlert, Check, Ban, Loader2,
} from 'lucide-react'
import { ai, streamChat, ChatEvent, ChatMessage, ChatToolCall } from '../services/api'
import { chatHistoryKey, chatModelKey, chatPendingKey } from '../services/aiChatStorage'
import Markdown from './chat/Markdown'
import ModelCombobox from './ModelCombobox'
import { displayToolCall, stripResultHeader } from './chat/toolCalls'

const META_LOOKUP_TOOLS = new Set(['search_tools', 'describe_tool'])
const MAX_SENT_MESSAGES = 300
// Read by the model, like the results the server writes, so it is not translated.
const UNKNOWN_RESULT =
  'No result: the connection ended while this action was running, so it may or may not have been carried out. ' +
  'Check the current state before you run it again.'

interface AiStatus {
  chat_enabled: boolean
  available: boolean
  provider: string | null
  model: string | null
  scope: string | null
  can_write: boolean
  user: string
}

type PendingConfirm = Extract<ChatEvent, { type: 'confirm_required' }>

function loadJson<T>(key: string, fallback: T): T {
  try {
    const raw = sessionStorage.getItem(key)
    return raw ? (JSON.parse(raw) as T) : fallback
  } catch {
    return fallback
  }
}

/** The newest turns. A turn is never cut, and the last two always stay, as on the server. */
function recentTurns(messages: ChatMessage[], max = MAX_SENT_MESSAGES): ChatMessage[] {
  if (messages.length <= max) return messages
  const starts = messages.flatMap((m, i) => (m.role === 'user' && messages[i - 1]?.role !== 'user' ? [i] : []))
  const fits = starts.find((i) => messages.length - i <= max)
  const lastTwo = starts[Math.max(starts.length - 2, 0)] ?? 0
  return messages.slice(Math.min(fits ?? lastTwo, lastTwo))
}

/** Browsers cap the storage of a site. Keep what fits instead of failing. */
function storeHistory(key: string, messages: ChatMessage[]) {
  for (const part of [messages, recentTurns(messages, 100), recentTurns(messages, 1)]) {
    try {
      sessionStorage.setItem(key, JSON.stringify(part))
      return
    } catch {
      // Too large: try with fewer turns.
    }
  }
  sessionStorage.removeItem(key)
}

function ToolCallCard({ call, result }: { call: ChatToolCall; result?: ChatMessage }) {
  const { t } = useTranslation('pages')
  const [open, setOpen] = useState(false)
  const { tool, args } = displayToolCall(call)
  const lookup = META_LOOKUP_TOOLS.has(call.name)
  const status = !result ? 'pending' : result.is_error ? 'error' : 'ok'
  return (
    <div className="rounded border border-border bg-muted/40 text-xs">
      <button
        type="button"
        className="flex w-full items-center gap-1.5 px-2 py-1 text-start"
        onClick={() => setOpen((o) => !o)}
      >
        {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
        <Wrench className="h-3 w-3 text-primary" />
        <span className="font-mono truncate">
          {lookup ? t('aiChat.toolLookup', { tool: call.name }) : tool}
        </span>
        <span
          className={`ms-auto ${
            status === 'error' ? 'text-red-400' : status === 'ok' ? 'text-green-400' : 'text-muted-foreground'
          }`}
        >
          {t(`aiChat.toolStatus.${status}`)}
        </span>
      </button>
      {open && (
        <div className="space-y-1 border-t border-border px-2 py-1">
          <pre className="whitespace-pre-wrap break-all font-mono">{JSON.stringify(lookup ? call.arguments : args, null, 2)}</pre>
          {result && (
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all font-mono text-muted-foreground">
              {stripResultHeader(result.content).slice(0, 4000)}
            </pre>
          )}
        </div>
      )}
    </div>
  )
}

export default function ChatDrawer() {
  const { t } = useTranslation(['pages', 'common'])
  const [status, setStatus] = useState<AiStatus | null>(null)
  const [open, setOpen] = useState(false)
  const [history, setHistory] = useState<ChatMessage[]>([])
  const [pending, setPending] = useState<PendingConfirm | null>(null)
  const [loadedFor, setLoadedFor] = useState<string | null>(null)
  const [streaming, setStreaming] = useState('')
  const [runningTool, setRunningTool] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [input, setInput] = useState('')
  const [model, setModel] = useState('')
  const [models, setModels] = useState<string[]>([])
  const abortRef = useRef<AbortController | null>(null)
  const clearedRef = useRef(false)
  const scrollRef = useRef<HTMLDivElement | null>(null)

  const refreshStatus = useCallback(() => {
    ai.status().then((r) => setStatus(r.data)).catch(() => setStatus(null))
  }, [])

  useEffect(() => {
    refreshStatus()
    window.addEventListener('ai-settings-changed', refreshStatus)
    return () => window.removeEventListener('ai-settings-changed', refreshStatus)
  }, [refreshStatus])

  const user = status?.user ?? null
  const provider = status?.provider ?? null

  useEffect(() => {
    if (user == null) return
    setHistory(loadJson(chatHistoryKey(user), []))
    setPending(loadJson(chatPendingKey(user), null))
    setLoadedFor(user)
  }, [user])

  useEffect(() => {
    if (loadedFor == null) return
    storeHistory(chatHistoryKey(loadedFor), history)
  }, [history, loadedFor])

  useEffect(() => {
    if (loadedFor == null) return
    if (pending) sessionStorage.setItem(chatPendingKey(loadedFor), JSON.stringify(pending))
    else sessionStorage.removeItem(chatPendingKey(loadedFor))
  }, [pending, loadedFor])

  useEffect(() => {
    setModel(provider ? localStorage.getItem(chatModelKey(provider)) || '' : '')
    setModels([])
  }, [provider])

  useEffect(() => {
    const el = scrollRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [history, streaming, pending, open])

  useEffect(() => {
    if (!open || !status?.available || !provider) return
    let stale = false
    ai.models()
      .then((r) => { if (!stale) setModels(r.data.models || []) })
      .catch(() => { if (!stale) setModels([]) })
    return () => { stale = true }
  }, [open, status?.available, provider])

  const results = useMemo(() => {
    const map: Record<string, ChatMessage> = {}
    for (const m of history) if (m.role === 'tool' && m.tool_call_id) map[m.tool_call_id] = m
    return map
  }, [history])

  // 'answered' once the server sent a message or an error, 'started' when it only got to running the approved action.
  const runTurn = async (
    base: ChatMessage[],
    confirmation?: { token: string; approved: boolean },
  ): Promise<'answered' | 'started' | 'unsent'> => {
    let responded = false
    let started = false
    clearedRef.current = false
    let finished = false
    setLoading(true)
    setError('')
    setStreaming('')
    let current = base
    const controller = new AbortController()
    abortRef.current = controller
    try {
      await streamChat(
        { messages: recentTurns(base), model: model || null, confirmation: confirmation || null },
        (ev) => {
          switch (ev.type) {
            case 'text':
              setStreaming((s) => s + ev.delta)
              break
            case 'message':
              responded = true
              current = [...current, ev.message]
              setHistory(current)
              if (ev.message.role === 'assistant') setStreaming('')
              if (ev.message.role === 'tool') setRunningTool(null)
              break
            case 'tool_call':
              started = true
              setRunningTool(ev.tool)
              break
            case 'confirm_required':
              setPending(ev)
              break
            case 'error':
              responded = true
              finished = true
              setError(ev.message)
              break
            case 'done':
              finished = true
              setRunningTool(null)
              break
          }
        },
        controller.signal,
      )
      if (!finished) setError(t('pages:aiChat.interrupted'))
    } catch (err: unknown) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setError(err instanceof Error ? err.message : String(err))
      }
    } finally {
      setLoading(false)
      setStreaming('')
      setRunningTool(null)
      abortRef.current = null
    }
    if (responded) return 'answered'
    return started ? 'started' : 'unsent'
  }

  const send = () => {
    const text = input.trim()
    if (!text || loading || pending) return
    setInput('')
    const next: ChatMessage[] = [...history, { role: 'user', content: text }]
    setHistory(next)
    void runTurn(next)
  }

  const decide = async (approved: boolean) => {
    if (!pending || loading) return
    const prev = pending
    setPending(null)
    const outcome = await runTurn(history, { token: prev.token, approved })
    if (clearedRef.current) return
    // A dropped request (network error, Stop) never reached the server, so the action is still pending.
    if (outcome === 'unsent') setPending(prev)
    if (outcome !== 'started') return
    // The server had begun the action when the connection ended, so offering it again could run it twice.
    const name = history.flatMap((m) => m.tool_calls || []).find((tc) => tc.id === prev.call_id)?.name ?? prev.tool
    setHistory([
      ...history,
      { role: 'tool', tool_call_id: prev.call_id, name, content: UNKNOWN_RESULT, is_error: true },
    ])
    setError(t('pages:aiChat.actionUnknown', { tool: prev.tool }))
  }

  const clear = () => {
    clearedRef.current = true
    abortRef.current?.abort()
    setHistory([])
    setPending(null)
    setError('')
  }

  const saveModel = (value: string) => {
    setModel(value)
    if (!provider) return
    if (value) localStorage.setItem(chatModelKey(provider), value)
    else localStorage.removeItem(chatModelKey(provider))
  }

  if (!status?.chat_enabled || !status.available) return null

  const pendingDisplay = pending
    ? { tool: pending.tool, args: pending.arguments }
    : null

  return (
    <>
      <button
        onClick={() => setOpen(true)}
        className="fixed bottom-48 end-0 z-40 h-28 w-10 rounded-s-lg bg-primary text-white shadow-lg hover:opacity-90 transition-opacity flex flex-col items-center justify-center gap-2"
        aria-label={t('pages:aiChat.open')}
      >
        <Bot className="w-5 h-5 shrink-0" />
        <span className="text-xs font-medium tracking-wide [writing-mode:vertical-rl] rotate-180">
          {t('pages:aiChat.launcher')}
        </span>
      </button>

      {open && <div className="fixed inset-0 z-50 bg-black/50" onClick={() => setOpen(false)} />}

      <aside
        role="dialog"
        aria-label={t('pages:aiChat.title')}
        className={`fixed inset-y-0 end-0 z-50 w-full max-w-xl bg-card border-border shadow-2xl transform transition-transform duration-200 flex flex-col ${
          open ? 'translate-x-0 border-s' : 'translate-x-full rtl:-translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-border shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <Bot className="h-5 w-5 text-primary shrink-0" />
            <div className="min-w-0">
              <p className="font-semibold">{t('pages:aiChat.title')}</p>
              <p className="text-xs text-muted-foreground truncate">
                {t('pages:aiChat.poweredBy', { provider: status.provider, model: model || status.model })}
                {!status.can_write && ` · ${t('pages:aiChat.readOnly')}`}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-1">
            <button
              onClick={clear}
              className="p-1.5 text-muted-foreground hover:text-secondary-foreground"
              aria-label={t('pages:aiChat.newChat')}
              title={t('pages:aiChat.newChat')}
            >
              <Trash2 className="w-4 h-4" />
            </button>
            <button
              onClick={() => setOpen(false)}
              className="p-1.5 text-muted-foreground hover:text-secondary-foreground"
              aria-label={t('common:actions.close')}
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        <div className="px-4 py-2 border-b border-border shrink-0 flex items-center gap-2">
          <label className="text-xs text-muted-foreground shrink-0" htmlFor="ai-chat-model">
            {t('pages:aiChat.model')}
          </label>
          <ModelCombobox
            id="ai-chat-model"
            className="flex-1"
            inputClassName="h-8 text-xs"
            options={models}
            placeholder={status.model || ''}
            value={model}
            onChange={saveModel}
          />
        </div>

        <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-3">
          {history.length === 0 && !loading && (
            <div className="text-sm text-muted-foreground space-y-2">
              <p>{t('pages:aiChat.empty')}</p>
              <p className="text-xs">{t('pages:aiChat.untrustedNote')}</p>
            </div>
          )}
          {history.map((m, idx) => {
            if (m.role === 'tool') return null
            if (m.role === 'user') {
              return (
                <div key={idx} className="flex justify-end">
                  <div className="max-w-[85%] rounded-lg bg-primary/15 px-3 py-2 text-sm whitespace-pre-wrap">{m.content}</div>
                </div>
              )
            }
            return (
              <div key={idx} className="space-y-1.5">
                {m.content && <Markdown text={m.content} />}
                {(m.tool_calls || []).map((tc) => (
                  <ToolCallCard key={tc.id} call={tc} result={results[tc.id]} />
                ))}
              </div>
            )
          })}
          {streaming && <Markdown text={streaming} />}
          {loading && (
            <p className="flex items-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="h-3 w-3 animate-spin" />
              {runningTool ? t('pages:aiChat.runningTool', { tool: runningTool }) : t('pages:aiChat.thinking')}
            </p>
          )}
          {pending && pendingDisplay && (
            <div className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 space-y-2 text-sm">
              <p className="flex items-center gap-2 font-semibold">
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                {pending.destructive ? t('pages:aiChat.confirmDestructive') : t('pages:aiChat.confirmTitle')}
              </p>
              <p className="font-mono text-xs">{pendingDisplay.tool}</p>
              {pending.description && <p className="text-xs text-muted-foreground">{pending.description}</p>}
              <pre className="max-h-48 overflow-auto rounded bg-muted p-2 text-xs font-mono whitespace-pre-wrap break-all">
                {JSON.stringify(pendingDisplay.args, null, 2)}
              </pre>
              <div className="flex gap-2">
                <button className="btn-primary text-xs flex items-center gap-1" onClick={() => void decide(true)} disabled={loading}>
                  <Check className="h-3 w-3" /> {t('pages:aiChat.approve')}
                </button>
                <button className="btn-secondary text-xs flex items-center gap-1" onClick={() => void decide(false)} disabled={loading}>
                  <Ban className="h-3 w-3" /> {t('pages:aiChat.reject')}
                </button>
              </div>
            </div>
          )}
          {error && <p className="text-sm text-red-400" role="alert">{error}</p>}
        </div>

        <form
          className="border-t border-border p-3 flex items-end gap-2 shrink-0"
          onSubmit={(e) => {
            e.preventDefault()
            send()
          }}
        >
          <textarea
            className="input flex-1 min-h-[2.5rem] max-h-40 resize-y text-sm"
            rows={2}
            placeholder={pending ? t('pages:aiChat.pendingPlaceholder') : t('pages:aiChat.placeholder')}
            value={input}
            disabled={!!pending}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                send()
              }
            }}
          />
          {loading ? (
            <button
              type="button"
              className="btn-secondary h-10 px-3"
              onClick={() => abortRef.current?.abort()}
              aria-label={t('pages:aiChat.stop')}
            >
              <Square className="h-4 w-4" />
            </button>
          ) : (
            <button
              type="submit"
              className="btn-primary h-10 px-3"
              disabled={!input.trim() || !!pending}
              aria-label={t('pages:aiChat.send')}
            >
              <Send className="h-4 w-4" />
            </button>
          )}
        </form>
      </aside>
    </>
  )
}
