import { Terminal, type ITheme } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { WebLinksAddon } from '@xterm/addon-web-links'
import { readText, writeText } from '@tauri-apps/plugin-clipboard-manager'
import { openUrl } from '@tauri-apps/plugin-opener'
import '@xterm/xterm/css/xterm.css'
import { showContextMenu } from './context-menu'

// Fixed dark theme matching the app shell (styles.css).
const THEME: ITheme = {
  background: '#1e1e1e',
  foreground: '#d4d4d4',
  cursor: '#d4d4d4',
  cursorAccent: '#1e1e1e',
  selectionBackground: '#264f78',
  black: '#000000',
  red: '#cd3131',
  green: '#0dbc79',
  yellow: '#e5e510',
  blue: '#2472c8',
  magenta: '#bc3fbc',
  cyan: '#11a8cd',
  white: '#e5e5e5',
  brightBlack: '#666666',
  brightRed: '#f14c4c',
  brightGreen: '#23d18b',
  brightYellow: '#f5f543',
  brightBlue: '#3b8eea',
  brightMagenta: '#d670d6',
  brightCyan: '#29b8db',
  brightWhite: '#ffffff'
}

/** App-level shortcut handler; returns true when it consumed the key. */
export type ShortcutHandler = (e: KeyboardEvent) => boolean

export interface TerminalHandle {
  term: Terminal
  /** Refit the grid to the container. */
  fit: () => void
  dispose: () => void
}

/**
 * An xterm terminal in `container` with fit + clickable links, Ctrl+Shift+C/V
 * copy/paste, a right-click menu, and app shortcuts kept out of the PTY.
 */
export function createTerminal(
  container: HTMLElement,
  onShortcut: ShortcutHandler
): TerminalHandle {
  const term = new Terminal({
    cursorBlink: true,
    cursorStyle: 'block',
    fontFamily: "'Cascadia Mono', Consolas, monospace",
    fontSize: 14,
    lineHeight: 1.1,
    scrollback: 5000,
    theme: THEME
  })
  const fitAddon = new FitAddon()
  term.loadAddon(fitAddon)
  term.open(container)

  // Links open in the default browser, never in the app window.
  term.loadAddon(
    new WebLinksAddon((event, uri) => {
      event.preventDefault()
      void openUrl(uri)
    })
  )

  const copy = (): void => {
    const selection = term.getSelection()
    if (selection) void writeText(selection)
  }
  const paste = (): void => {
    void readText().then((text) => {
      if (text) term.paste(text)
      term.focus()
    })
  }

  const onContextMenu = (e: MouseEvent): void => {
    e.preventDefault()
    showContextMenu(e.clientX, e.clientY, [
      { label: 'Copy', enabled: term.hasSelection(), action: copy },
      { label: 'Paste', action: paste },
      'separator',
      { label: 'Select all', action: () => term.selectAll() },
      { label: 'Clear', action: () => term.clear() }
    ])
  }
  container.addEventListener('contextmenu', onContextMenu)

  term.attachCustomKeyEventHandler((e): boolean => {
    if (e.type !== 'keydown') return true
    if (e.ctrlKey && e.shiftKey && (e.code === 'KeyC' || e.code === 'KeyV')) {
      if (e.code === 'KeyC') copy()
      else paste()
      e.preventDefault()
      return false
    }
    // Keep app shortcuts out of the PTY and from also reaching the window listener.
    if (onShortcut(e)) {
      e.preventDefault()
      e.stopPropagation()
      return false
    }
    return true
  })

  const fit = (): void => {
    // A hidden tab has no layout box; fitting it would shrink the remote PTY.
    if (!container.clientWidth || !container.clientHeight) return
    try {
      fitAddon.fit()
    } catch {
      /* not measurable yet */
    }
  }
  const resizeObserver = new ResizeObserver(fit)
  resizeObserver.observe(container)
  fit()

  return {
    term,
    fit,
    dispose: () => {
      resizeObserver.disconnect()
      container.removeEventListener('contextmenu', onContextMenu)
      term.dispose()
    }
  }
}
