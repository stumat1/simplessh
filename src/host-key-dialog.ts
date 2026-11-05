import type { HostKeyPrompt } from './generated/HostKeyPrompt'
import { byId, trapFocus } from './dom'

const UNKNOWN_MSG =
  'You are connecting to this server for the first time. Check that the fingerprint matches the one the server shows (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) before continuing.'
const CHANGED_MSG =
  'WARNING: the host key does not match the one trusted before. This can mean a man-in-the-middle attack. Only continue if you know the key changed legitimately (for example, the server was reinstalled).'

export interface HostKeyDialog {
  /**
   * Resolves true if the user trusts the key. Prompts are queued, so several
   * tabs connecting at once get one dialog at a time. `takeFocus` is false for
   * prompts from background tabs, so typing elsewhere isn't hijacked. When
   * `signal` aborts (the session ended), the prompt is dismissed or skipped.
   */
  ask: (prompt: HostKeyPrompt, takeFocus: () => boolean, signal: AbortSignal) => Promise<boolean>
}

export function setupHostKeyDialog(): HostKeyDialog {
  const view = byId('hostkey-view')
  const card = view.querySelector<HTMLElement>('.card')!
  const title = byId('hostkey-title')
  const hostEl = byId('hostkey-host')
  const algEl = byId('hostkey-alg')
  const fpEl = byId('hostkey-fp')
  const knownLine = byId('hostkey-known-line')
  const knownEl = byId('hostkey-known')
  const knownWhere = byId('hostkey-known-where')
  const warning = byId('hostkey-warning')
  const storeWarning = byId('hostkey-store-warning')
  const acceptBtn = byId<HTMLButtonElement>('hostkey-accept')
  const cancelBtn = byId<HTMLButtonElement>('hostkey-cancel')

  let resolve: ((accepted: boolean) => void) | null = null
  let releaseTrap: (() => void) | null = null
  let queue: Promise<unknown> = Promise.resolve()

  function close(accepted: boolean): void {
    view.classList.add('hidden')
    releaseTrap?.()
    releaseTrap = null
    const r = resolve
    resolve = null
    r?.(accepted)
  }

  acceptBtn.addEventListener('click', () => close(true))
  cancelBtn.addEventListener('click', () => close(false))
  // Escape denies: the safe default for a trust decision.
  view.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault()
      close(false)
    }
  })

  function show(info: HostKeyPrompt, takeFocus: boolean, signal: AbortSignal): Promise<boolean> {
    if (signal.aborted) return Promise.resolve(false)
    return new Promise<boolean>((r) => {
      resolve = r
      signal.addEventListener(
        'abort',
        () => {
          if (resolve === r) close(false)
        },
        { once: true }
      )
      const changed = info.status === 'changed'
      // textContent only: never interpret server-provided data as markup.
      title.textContent = changed ? '⚠ Host key changed' : 'Unknown host key'
      title.classList.toggle('danger', changed)
      hostEl.textContent = `${info.host}:${info.port}`
      algEl.textContent = info.algorithm
      fpEl.textContent = info.fingerprint
      warning.textContent = changed ? CHANGED_MSG : UNKNOWN_MSG
      knownLine.classList.toggle('hidden', !(changed && info.knownFingerprint))
      knownEl.textContent = info.knownFingerprint ?? ''
      knownWhere.textContent = info.knownLocation ? ` (in ${info.knownLocation})` : ''
      storeWarning.textContent = info.storeWarning
        ? `A known_hosts file could not be read, so a key trusted there can't be checked and a changed key could look unknown. (${info.storeWarning})`
        : ''
      storeWarning.classList.toggle('hidden', !info.storeWarning)

      view.classList.remove('hidden')
      releaseTrap = trapFocus(card)
      // Default focus on Cancel: the safe choice.
      if (takeFocus) cancelBtn.focus()
    })
  }

  return {
    ask: (prompt, takeFocus, signal) => {
      const answer = queue.then(() => show(prompt, takeFocus(), signal))
      queue = answer.catch(() => {})
      return answer
    }
  }
}
