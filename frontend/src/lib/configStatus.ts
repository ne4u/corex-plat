import { getConfigStatus } from '../services/api'

/** Fetch config status immediately and pass the result to Layout via event
 * detail so the apply banner appears without waiting for the 10s poll. */
export async function notifyConfigChanged() {
  let unapplied: boolean
  try {
    const sr = await getConfigStatus()
    unapplied = sr.data.unapplied
  } catch {
    // If the status check fails, assume unapplied so the banner shows.
    unapplied = true
  }
  window.dispatchEvent(new CustomEvent('config-status-changed', { detail: { unapplied } }))
}
