import { getCurrentWindow } from '@tauri-apps/api/window'
import { ask } from '@tauri-apps/plugin-dialog'
import { describe, errorMessage, Session } from './api'
import { createConnectForm, type ConnectForm } from './connect-form'
import { button, h } from './dom'
import type { ConnectRequest } from './generated/ConnectRequest'
import type { HostKeyPrompt } from './generated/HostKeyPrompt'
import type { SessionEvent } from './generated/SessionEvent'
import type { SessionState } from './generated/SessionState'
import { createTerminal, type ShortcutHandler, type TerminalHandle } from './terminal'

/** What a tab shows. Derived only from its session's own event stream. */
type View =
  | { kind: 'form' }
  | { kind: 'connecting'; step: string }
  | { kind: 'live' }
  | { kind: 'ended'; message: string }

/** What a tab needs from the tab manager. */
export interface TabHost {
  onShortcut: ShortcutHandler
  activate(tab: Tab): void
  isActive(tab: Tab): boolean
  /** Whether any other tab has a session that hasn't closed. */
  othersBusy(tab: Tab): boolean
  askHostKey(tab: Tab, prompt: HostKeyPrompt, signal: AbortSignal): Promise<boolean>
  changed(tab: Tab): void
  close(tab: Tab): void
}

/** One connection attempt. Events from an attempt that was replaced are ignored. */
interface Attempt {
  req: ConnectRequest
  session: Promise<Session>
  /** Set once `open` resolves; input and resizes go here. */
  current: Session | null
  wentLive: boolean
  cancelled: boolean
  closed: boolean
  /** Aborted when the attempt ends, which dismisses its host-key prompt. */
  done: AbortController
}

const STEPS: Partial<Record<SessionState['phase'], string>> = {
  connecting: 'Connecting…',
  awaitingHostKey: 'Check the host key to continue.',
  authenticating: 'Authenticating…'
}

const STATUS_DOT: Record<View['kind'], string> = {
  form: '',
  connecting: 'connecting',
  live: 'ready',
  ended: 'closed'
}

function overlay(heading: string) {
  const root = h('div', 'overlay')
  const card = h('div', 'card')
  const message = h('p', 'hint')
  const actions = h('div', 'card-actions')
  card.append(h('h2', '', heading), message, actions)
  root.append(card)
  return { root, message, actions }
}

export class Tab {
  readonly pane = h('div', 'tab-pane')
  readonly button = h('div', 'tab')
  private readonly titleEl = h('span', 'tab-title')
  private readonly dot = h('span', 'tab-dot')
  private readonly termContainer = h('div', 'tab-terminal')
  private readonly form: ConnectForm
  private readonly connectingView = overlay('Connecting…')
  private readonly endedView = overlay('Connection closed')
  private readonly cancelBtn: HTMLButtonElement
  private readonly reconnectBtn: HTMLButtonElement
  private terminal: TerminalHandle | null = null
  private view: View = { kind: 'form' }
  private attempt: Attempt | null = null
  private title = 'New tab'

  constructor(private readonly host: TabHost) {
    this.form = createConnectForm((req) => this.connect(req))
    this.cancelBtn = button('Cancel', 'btn-secondary', () => this.cancel())
    this.connectingView.actions.append(this.cancelBtn)
    this.reconnectBtn = button('Reconnect', '', () => {
      if (this.attempt) this.connect(this.attempt.req)
    })
    this.endedView.actions.append(
      this.reconnectBtn,
      button('Edit connection', 'btn-secondary', () => this.editConnection()),
      button('Quit', 'btn-secondary', () => void this.quitApp())
    )
    this.pane.append(
      this.termContainer,
      this.form.element,
      this.connectingView.root,
      this.endedView.root
    )

    const closeBtn = button('×', 'tab-close')
    closeBtn.title = 'Close tab (Ctrl+Shift+W)'
    closeBtn.addEventListener('click', (e) => {
      e.stopPropagation()
      host.close(this)
    })
    this.button.append(this.dot, this.titleEl, closeBtn)
    this.button.addEventListener('click', () => host.activate(this))
    this.setTitle('New tab', '')
    this.render()
  }

  // --- Connection lifecycle ---

  private connect(req: ConnectRequest): void {
    this.abandonAttempt()
    this.form.setError('')
    this.form.setBusy(true)
    this.setTitle(`${req.username}@${req.host}`, describe(req))
    const { term } = this.ensureTerminal()
    term.reset()

    // The listener only runs once messages arrive, after `attempt` is assigned.
    const mine = (): boolean => this.attempt === attempt
    const session = Session.open(
      req,
      { cols: term.cols, rows: term.rows },
      {
        output: (bytes) => {
          if (mine()) term.write(bytes)
        },
        event: (event) => {
          if (mine()) this.onEvent(attempt, event)
        }
      }
    )
    const attempt: Attempt = {
      req,
      session,
      current: null,
      wentLive: false,
      cancelled: false,
      closed: false,
      done: new AbortController()
    }
    this.attempt = attempt
    attempt.session.then(
      (session) => {
        attempt.current = session
        // Cancelled or closed before the id was known: make sure it goes away.
        if (!mine() || attempt.cancelled) void session.close()
      },
      // Refused before a session existed (e.g. invalid input): no events will come.
      (err) => {
        if (mine()) this.finish(attempt, errorMessage(err))
      }
    )
    this.setView({ kind: 'connecting', step: STEPS.connecting! })
  }

  private onEvent(attempt: Attempt, event: SessionEvent): void {
    switch (event.type) {
      case 'state':
        this.onState(attempt, event.state)
        break
      case 'hostKey':
        void this.host
          .askHostKey(this, event.prompt, attempt.done.signal)
          .then(async (accept) => (await attempt.session).answerHostKey(accept))
          .catch(() => {})
        break
      case 'notice':
        this.terminal?.term.writeln(`\x1b[33m[simplessh] ${event.message}\x1b[0m`)
        break
    }
  }

  private onState(attempt: Attempt, state: SessionState): void {
    switch (state.phase) {
      case 'ready':
        attempt.wentLive = true
        this.form.setBusy(false)
        this.setView({ kind: 'live' })
        break
      case 'closed':
        this.finish(attempt, state.error)
        break
      default:
        this.setView({ kind: 'connecting', step: STEPS[state.phase] ?? '' })
    }
  }

  /** The attempt is over: offer a reconnect after a live session, else back to the form. */
  private finish(attempt: Attempt, error?: string): void {
    attempt.closed = true
    attempt.current = null
    attempt.done.abort()
    this.form.setBusy(false)
    if (attempt.wentLive) {
      this.terminal?.term.writeln('\r\n\x1b[90m[session closed]\x1b[0m')
      this.setView({ kind: 'ended', message: error ?? 'The session ended.' })
    } else {
      this.form.prefill(attempt.req)
      this.form.setError(attempt.cancelled ? '' : (error ?? ''))
      this.setView({ kind: 'form' })
    }
  }

  private cancel(): void {
    const attempt = this.attempt
    if (!attempt || attempt.closed) return
    attempt.cancelled = true
    this.cancelBtn.disabled = true
    void attempt.session.then((s) => s.close()).catch(() => {})
  }

  /** Close the current session, if any, and stop listening to it. */
  private abandonAttempt(): void {
    const attempt = this.attempt
    if (!attempt) return
    this.attempt = null
    attempt.done.abort()
    if (!attempt.closed) void attempt.session.then((s) => s.close()).catch(() => {})
  }

  private editConnection(): void {
    if (this.attempt) this.form.prefill(this.attempt.req)
    this.setView({ kind: 'form' })
  }

  private async quitApp(): Promise<void> {
    if (this.host.othersBusy(this)) {
      const ok = await ask('Other tabs still have open connections. Quit anyway?', {
        title: 'simplessh',
        kind: 'warning'
      })
      if (!ok) return
    }
    await getCurrentWindow().close()
  }

  // --- Rendering ---

  private ensureTerminal(): TerminalHandle {
    if (this.terminal) return this.terminal
    const handle = createTerminal(this.termContainer, this.host.onShortcut)
    handle.term.onData((data) => this.attempt?.current?.send(data))
    handle.term.onResize(({ cols, rows }) => this.attempt?.current?.resize(cols, rows))
    this.terminal = handle
    return handle
  }

  private setTitle(title: string, tooltip: string): void {
    this.title = title
    this.titleEl.textContent = title
    this.button.title = tooltip || title
  }

  private setView(view: View): void {
    this.view = view
    this.render()
    if (this.host.isActive(this)) this.focus()
    this.host.changed(this)
  }

  private render(): void {
    const { kind } = this.view
    this.connectingView.root.style.display = kind === 'connecting' ? 'flex' : 'none'
    this.endedView.root.style.display = kind === 'ended' ? 'flex' : 'none'
    if (this.view.kind === 'connecting') {
      this.connectingView.message.textContent = `${this.button.title}: ${this.view.step}`
      this.cancelBtn.disabled = this.attempt?.cancelled ?? false
    }
    if (this.view.kind === 'ended') this.endedView.message.textContent = this.view.message
    if (kind === 'form') this.form.show()
    else this.form.hide()
    this.dot.dataset.status = STATUS_DOT[kind]
  }

  private focus(): void {
    switch (this.view.kind) {
      case 'live':
        this.terminal?.fit()
        this.terminal?.term.focus()
        break
      case 'ended':
        this.reconnectBtn.focus()
        break
      case 'form':
        this.form.focus()
        break
    }
  }

  // --- Used by the tab manager ---

  show(): void {
    this.pane.style.display = 'block'
    this.focus()
  }

  hide(): void {
    this.pane.style.display = 'none'
  }

  isLive(): boolean {
    return this.view.kind === 'live'
  }

  /** Connecting or connected. */
  isBusy(): boolean {
    return this.attempt !== null && !this.attempt.closed
  }

  describe(): string {
    return this.button.title
  }

  statusText(): string {
    switch (this.view.kind) {
      case 'live':
        return `Connected: ${this.title}`
      case 'connecting':
        return `${this.title}: ${this.view.step}`
      case 'ended':
        return `Disconnected: ${this.title}`
      default:
        return 'Not connected'
    }
  }

  dispose(): void {
    this.abandonAttempt()
    this.terminal?.dispose()
    this.terminal = null
    this.form.dispose()
    this.pane.remove()
    this.button.remove()
  }
}
