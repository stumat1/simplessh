// The UI's only door to the backend. Payload types are generated from Rust
// (src/generated, via `npm run bindings`); command names are checked against
// the Rust handler list by a test in src-tauri/src/commands.rs.
import { Channel, invoke } from '@tauri-apps/api/core'
import type { ConnectRequest } from './generated/ConnectRequest'
import type { HostEntry } from './generated/HostEntry'
import type { SessionEvent } from './generated/SessionEvent'
import type { Target } from './generated/Target'
import type { TerminalSize } from './generated/TerminalSize'

type Command =
  | 'session_open'
  | 'session_input'
  | 'session_resize'
  | 'session_answer_host_key'
  | 'session_close'
  | 'password_saved'
  | 'password_forget'
  | 'hosts_list'
  | 'hosts_save'
  | 'hosts_delete'
  | 'app_notices'

function call<T = void>(command: Command, args?: Record<string, unknown>): Promise<T> {
  return invoke<T>(command, args)
}

/** Frame tags; see src-tauri/src/sink.rs. */
const FRAME_OUTPUT = 0
const FRAME_EVENT = 1
const decoder = new TextDecoder()

export interface SessionListener {
  /** Raw terminal bytes. */
  output(bytes: Uint8Array): void
  /** State changes, host-key prompts and notices, in order with the output. */
  event(event: SessionEvent): void
}

/**
 * One SSH connection. Everything it reports arrives in order on its own
 * channel and always ends with a `closed` state, possibly before `open()`
 * resolves for a fast failure.
 */
export class Session {
  private constructor(readonly id: string) {}

  static async open(
    req: ConnectRequest,
    size: TerminalSize,
    listener: SessionListener
  ): Promise<Session> {
    const onEvent = new Channel<ArrayBuffer>()
    onEvent.onmessage = (buffer) => {
      const frame = new Uint8Array(buffer)
      const body = frame.subarray(1)
      if (frame[0] === FRAME_OUTPUT) listener.output(body)
      else if (frame[0] === FRAME_EVENT) listener.event(JSON.parse(decoder.decode(body)))
    }
    return new Session(await call<string>('session_open', { req, size, onEvent }))
  }

  send(data: string): void {
    void call('session_input', { id: this.id, data })
  }

  /** xterm's binary data: one char per byte (some mouse reports). */
  sendBinary(data: string): void {
    void call('session_input', { id: this.id, data, binary: true })
  }

  resize(cols: number, rows: number): void {
    void call('session_resize', { id: this.id, cols, rows })
  }

  answerHostKey(accept: boolean): Promise<void> {
    return call('session_answer_host_key', { id: this.id, accept })
  }

  close(): Promise<void> {
    return call('session_close', { id: this.id })
  }
}

export const passwords = {
  /** Whether a password is saved; the password itself never reaches the UI. */
  saved: (target: Target) => call<boolean>('password_saved', { target }),
  forget: (target: Target) => call('password_forget', { target })
}

export const hosts = {
  list: () => call<HostEntry[]>('hosts_list'),
  save: (entry: HostEntry) => call<HostEntry>('hosts_save', { entry }),
  delete: (id: string) => call('hosts_delete', { id })
}

export const app = {
  /** Problems found at startup (unreadable files, the v1 import), shown once. */
  notices: () => call<string[]>('app_notices')
}

export function targetOf(t: Target): Target {
  return { host: t.host, port: t.port, username: t.username }
}

export function describe(t: Target): string {
  return `${t.username}@${t.host}:${t.port}`
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
