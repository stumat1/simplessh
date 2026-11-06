import { ask } from '@tauri-apps/plugin-dialog'
import { describe, errorMessage, hosts, passwords, targetOf } from './api'
import { button, h } from './dom'
import type { ConnectRequest } from './generated/ConnectRequest'
import type { HostEntry } from './generated/HostEntry'
import type { Target } from './generated/Target'

export interface ConnectForm {
  element: HTMLElement
  show: () => void
  hide: () => void
  focus: () => void
  setError: (message: string) => void
  setBusy: (busy: boolean) => void
  /** Fill the fields from an earlier request (never the password). */
  prefill: (req: ConnectRequest) => void
  dispose: () => void
}

/** Broadcast so every open connect form refreshes its saved-hosts list. */
const HOSTS_CHANGED = 'simplessh:hosts-changed'
const announceHostsChanged = (): void => void window.dispatchEvent(new Event(HOSTS_CHANGED))

// Static markup: nothing is interpolated into it.
const TEMPLATE = `
  <form class="card connect-card" autocomplete="off">
    <h2>New SSH Connection</h2>
    <section class="saved-section hidden">
      <div class="section-label">Saved hosts</div>
      <ul class="host-list"></ul>
    </section>
    <label>Name <input class="f-name" type="text" placeholder="e.g. NAS (used if saved)" /></label>
    <label>Host <input class="f-host" type="text" placeholder="192.168.1.10" required /></label>
    <label>Port <input class="f-port" type="number" value="22" min="1" max="65535" /></label>
    <label>Username <input class="f-user" type="text" required /></label>
    <label>Password <input class="f-pass" type="password" /></label>
    <label class="checkbox"><input class="f-save-pass" type="checkbox" /> Save password</label>
    <label class="checkbox"><input class="f-save-host" type="checkbox" /> Save this host</label>
    <p class="hint"><span class="f-hint"></span> <button type="button" class="link-btn f-forget hidden">Forget it</button></p>
    <p class="error" role="alert"></p>
    <button type="submit">Connect</button>
  </form>
`

const confirm = (message: string): Promise<boolean> =>
  ask(message, { title: 'simplessh', kind: 'warning' })

/** A self-contained connect view, one per tab. Calls `onConnect` with a validated request. */
export function createConnectForm(onConnect: (req: ConnectRequest) => void): ConnectForm {
  const view = h('div', 'overlay')
  view.innerHTML = TEMPLATE
  const q = <T extends HTMLElement>(sel: string): T => {
    const node = view.querySelector<T>(sel)
    if (!node) throw new Error(`connect-form: missing ${sel}`)
    return node
  }
  const form = q<HTMLFormElement>('form')
  const name = q<HTMLInputElement>('.f-name')
  const host = q<HTMLInputElement>('.f-host')
  const port = q<HTMLInputElement>('.f-port')
  const user = q<HTMLInputElement>('.f-user')
  const pass = q<HTMLInputElement>('.f-pass')
  const savePass = q<HTMLInputElement>('.f-save-pass')
  const saveHost = q<HTMLInputElement>('.f-save-host')
  const hintEl = q<HTMLElement>('.f-hint')
  const forgetBtn = q<HTMLButtonElement>('.f-forget')
  const errorEl = q<HTMLElement>('.error')
  const submit = q<HTMLButtonElement>('button[type="submit"]')
  const savedSection = q<HTMLElement>('.saved-section')
  const hostList = q<HTMLUListElement>('.host-list')

  /** The port field, or null when it isn't a whole number from 1 to 65535. */
  const portValue = (): number | null => {
    if (port.validity.badInput) return null
    const raw = port.value.trim()
    if (raw === '') return 22
    const n = Number(raw)
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null
  }

  /** Callers check `portValue()` first; an invalid port reads as 22 here. */
  const target = (): Target => ({
    host: host.value.trim(),
    port: portValue() ?? 22,
    username: user.value.trim()
  })

  /** A failed lookup (e.g. Credential Manager unavailable) reads as "none saved". */
  const savedQuietly = (t: Target): Promise<boolean> => passwords.saved(t).catch(() => false)

  // --- Saved-password hint ---
  /** Whether a password is saved for the target in the fields. */
  let hasSaved = false

  function renderHint(): void {
    hintEl.textContent = !hasSaved
      ? ''
      : savePass.checked
        ? 'A saved password will be used. Type a new one to replace it.'
        : 'A saved password will be used. A password typed here is used once and not saved.'
    pass.placeholder = hasSaved ? '•••••••• (saved)' : ''
    forgetBtn.classList.toggle('hidden', !hasSaved)
  }

  async function refreshHint(): Promise<void> {
    const t = target()
    hasSaved = portValue() !== null && Boolean(t.host && t.username) && (await savedQuietly(t))
    // A saved password stays saved: a new one typed here replaces it once it works.
    if (hasSaved) savePass.checked = true
    renderHint()
  }
  for (const input of [host, port, user]) input.addEventListener('change', () => void refreshHint())
  savePass.addEventListener('change', renderHint)

  forgetBtn.addEventListener('click', async () => {
    const t = target()
    if (!(await confirm(`Forget the saved password for ${describe(t)}?`))) return
    await passwords.forget(t)
    await refreshHint()
  })

  // --- Submitting ---
  async function handleSubmit(): Promise<void> {
    errorEl.textContent = ''
    const t = target()
    if (!t.host || !t.username) {
      errorEl.textContent = 'Host and username are required.'
      return
    }
    if (portValue() === null) {
      errorEl.textContent = 'The port must be a whole number from 1 to 65535.'
      return
    }
    if (!pass.value && !(await savedQuietly(t))) {
      errorEl.textContent = 'Enter a password (none is saved for these credentials).'
      return
    }
    if (saveHost.checked) {
      const entryName = name.value.trim()
      if (!entryName) {
        errorEl.textContent = 'Enter a name for this host.'
        return
      }
      try {
        await hosts.save({ id: '', name: entryName, ...t, savePassword: savePass.checked })
        announceHostsChanged()
      } catch (err) {
        // Not saving the host shouldn't stop the connection.
        errorEl.textContent = `Host not saved: ${errorMessage(err)}`
      }
    }
    onConnect({ ...t, password: pass.value || undefined, savePassword: savePass.checked })
  }
  form.addEventListener('submit', (e) => {
    e.preventDefault()
    void handleSubmit()
  })

  // --- Saved hosts ---
  function fill(fields: Target & { name?: string; savePassword?: boolean }): void {
    name.value = fields.name ?? ''
    host.value = fields.host
    port.value = String(fields.port)
    user.value = fields.username
    pass.value = ''
    if (fields.savePassword !== undefined) savePass.checked = fields.savePassword
  }

  /** Connect straight away when a password is saved; otherwise ask for it. */
  async function open(entry: HostEntry): Promise<void> {
    fill(entry)
    if (await savedQuietly(targetOf(entry))) {
      onConnect({ ...targetOf(entry), savePassword: false })
    } else {
      void refreshHint()
      pass.focus()
    }
  }

  async function remove(entry: HostEntry, all: HostEntry[]): Promise<void> {
    const shared = all.some(
      (o) =>
        o.id !== entry.id &&
        o.host === entry.host &&
        o.port === entry.port &&
        o.username === entry.username
    )
    const forgetsPassword = !shared && (await savedQuietly(targetOf(entry)))
    const ok = await confirm(
      `Delete the saved host "${entry.name}"?${forgetsPassword ? ' Its saved password will also be removed.' : ''}`
    )
    if (!ok) return
    try {
      await hosts.delete(entry.id)
    } catch (err) {
      errorEl.textContent = `Host not deleted: ${errorMessage(err)}`
    }
    announceHostsChanged()
    void refreshHint()
  }

  function render(entries: HostEntry[]): void {
    hostList.replaceChildren()
    savedSection.classList.toggle('hidden', entries.length === 0)
    for (const entry of entries) {
      const openBtn = button('', 'list-main', () => void open(entry))
      openBtn.append(h('span', 'list-name', entry.name), h('span', 'list-meta', describe(entry)))
      const del = button('×', 'list-del', () => void remove(entry, entries))
      del.title = 'Delete host'
      const row = h('li', 'list-row')
      row.append(openBtn, del)
      hostList.appendChild(row)
    }
  }

  const refreshHosts = (): void =>
    void hosts.list().then(render, (err) => (errorEl.textContent = errorMessage(err)))
  window.addEventListener(HOSTS_CHANGED, refreshHosts)

  return {
    element: view,
    show: () => {
      view.style.display = 'flex'
      refreshHosts()
      void refreshHint()
    },
    hide: () => {
      view.style.display = 'none'
    },
    focus: () => host.focus(),
    setError: (message) => {
      errorEl.textContent = message
    },
    setBusy: (busy) => {
      submit.disabled = busy
      submit.textContent = busy ? 'Connecting…' : 'Connect'
    },
    prefill: (req) => fill(req),
    dispose: () => window.removeEventListener(HOSTS_CHANGED, refreshHosts)
  }
}
