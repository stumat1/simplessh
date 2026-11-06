import { ask } from '@tauri-apps/plugin-dialog'
import type { HostKeyPrompt } from './generated/HostKeyPrompt'
import type { HostKeyDialog } from './host-key-dialog'
import { Tab, type TabHost } from './tab'
import type { ShortcutHandler } from './terminal'

/** The tab bar and the active pane. Each tab manages its own session. */
export class TabManager implements TabHost {
  private readonly tabs: Tab[] = []
  private active: Tab | null = null
  /** Tabs whose close confirmation is open (a repeated Ctrl+Shift+W is ignored). */
  private readonly confirmingClose = new Set<Tab>()

  constructor(
    private readonly tabBar: HTMLElement,
    private readonly content: HTMLElement,
    private readonly newTabButton: HTMLElement,
    private readonly statusEl: HTMLElement,
    private readonly hostKeys: HostKeyDialog,
    readonly onShortcut: ShortcutHandler
  ) {
    newTabButton.addEventListener('click', () => this.newTab())
  }

  newTab(): Tab {
    const tab = new Tab(this)
    this.tabs.push(tab)
    this.content.appendChild(tab.pane)
    this.tabBar.insertBefore(tab.button, this.newTabButton)
    this.activate(tab)
    return tab
  }

  activate(tab: Tab): void {
    if (this.active !== tab) {
      this.active?.hide()
      this.active?.button.classList.remove('active')
      this.active = tab
      tab.button.classList.add('active')
    }
    tab.show()
    this.refreshStatus()
  }

  /** Ctrl+Tab / Ctrl+Shift+Tab, wrapping around. */
  activateAdjacent(step: -1 | 1): void {
    if (!this.active || this.tabs.length < 2) return
    const i = this.tabs.indexOf(this.active)
    this.activate(this.tabs[(i + step + this.tabs.length) % this.tabs.length])
  }

  isActive(tab: Tab): boolean {
    return this.active === tab
  }

  /** Tabs connecting or connected. */
  busyCount(): number {
    return this.tabs.filter((t) => t.isBusy()).length
  }

  askHostKey(tab: Tab, prompt: HostKeyPrompt, signal: AbortSignal): Promise<boolean> {
    // Never switch tabs for a prompt; only take focus if the user is already there.
    return this.hostKeys.ask(prompt, () => this.active === tab, signal)
  }

  changed(tab: Tab): void {
    if (this.active === tab) this.refreshStatus()
  }

  close(tab: Tab): void {
    void this.closeTab(tab)
  }

  closeActive(): void {
    if (this.active) this.close(this.active)
  }

  private async closeTab(tab: Tab): Promise<void> {
    if (this.confirmingClose.has(tab)) return
    if (tab.isLive()) {
      this.confirmingClose.add(tab)
      try {
        const ok = await ask(`Disconnect from ${tab.describe()} and close this tab?`, {
          title: 'simplessh',
          kind: 'warning'
        })
        if (!ok) return
      } finally {
        this.confirmingClose.delete(tab)
      }
    }
    const index = this.tabs.indexOf(tab)
    if (index < 0) return
    tab.dispose()
    this.tabs.splice(index, 1)
    if (this.active === tab) {
      this.active = null
      const next = this.tabs[index] ?? this.tabs[index - 1]
      if (next) this.activate(next)
      else this.newTab() // always keep one tab
    }
  }

  private refreshStatus(): void {
    this.statusEl.textContent = this.active?.statusText() ?? 'No tabs'
  }
}
