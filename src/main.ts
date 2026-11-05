import './styles.css'
import { getVersion } from '@tauri-apps/api/app'
import { app } from './api'
import { byId } from './dom'
import { setupHostKeyDialog } from './host-key-dialog'
import { TabManager } from './tabs'

function bootstrap(): void {
  // No WebView2 default menu anywhere; the terminal adds its own.
  window.addEventListener('contextmenu', (e) => e.preventDefault())

  // Tab open/close need Shift: plain Ctrl+T / Ctrl+W belong to the shell
  // (readline's transpose-chars / delete-word).
  const onShortcut = (e: KeyboardEvent): boolean => {
    if (!e.ctrlKey || e.altKey || e.metaKey) return false
    if (e.code === 'KeyT' && e.shiftKey) tabs.newTab()
    else if (e.code === 'KeyW' && e.shiftKey) tabs.closeActive()
    else if (e.code === 'Tab') tabs.activateAdjacent(e.shiftKey ? -1 : 1)
    else return false
    return true
  }

  const tabs = new TabManager(
    byId('tabbar'),
    byId('content'),
    byId('new-tab'),
    byId('status'),
    setupHostKeyDialog(),
    onShortcut
  )

  // When focus is outside a terminal (e.g. the connect form).
  window.addEventListener('keydown', (e) => {
    if (onShortcut(e)) e.preventDefault()
  })

  void getVersion().then((v) => (byId('version').textContent = `v${v}`))
  void app.notices().then(showNotices)
  tabs.newTab()
}

function showNotices(notices: string[]): void {
  if (notices.length === 0) return
  const bar = byId('notice')
  byId('notice-text').textContent = notices.join(' ')
  byId('notice-close').addEventListener('click', () => bar.classList.add('hidden'))
  bar.classList.remove('hidden')
}

bootstrap()
