export interface TourStep {
  id: string
  title: string
  text: string
  target: string
  path?: string
  panel?: string
  admin: boolean
  prepare?: 'launcher'
  page?: 'bots' | 'bot' | 'routing' | 'swarm'
  open?: string
  kind?: 'info' | 'model' | 'final'
  optional?: boolean
  keepMenu?: boolean
}

export const TOUR_RESTART = 'handyswarm:tour-restart'
export const TOUR_STAGE = 'handyswarm:tour-stage'
export const TOUR_END = 'handyswarm:tour-end'

export function restartTour(): void {
  window.dispatchEvent(new Event(TOUR_RESTART))
}

/** Ordered tour: finish every feature on one screen before moving to the next. */
export const TOUR_STEPS: TourStep[] = [
  { id: 'overview', title: 'Overview', text: 'This is Overview. Each cube is a computer in your swarm, and the lines show how your computers are connected.', target: '[data-overview-setup], [data-overview-world]', admin: true, open: '/office', kind: 'info' },
  { id: 'overview-computer', title: 'Overview', text: 'Click this computer to open its details.', target: '[data-cube]', panel: '[data-overview-drawer]', admin: true, open: '/office', optional: true },
  { id: 'overview-details', title: 'Overview', text: 'Here you can see which model this computer runs, whether it is busy, and how to fix any problem. You can also change how it looks.', target: '[data-overview-drawer]', admin: true, open: '/office', kind: 'info', optional: true },

  { id: 'model-choice', title: 'Set up your AI', text: 'Now get an AI running on this computer. Scan for models and model servers that are already running, or set up a new model and server.', target: '[data-model-quick-setup]', admin: true, open: '/models', kind: 'model' },
  { id: 'model-existing', title: 'Use an existing model server', text: 'Choose Use this to import a server that was found. You can also enter an address manually or set up a new model and server.', target: '[data-model-quick-setup]', admin: true, open: '/models', kind: 'model' },
  { id: 'model-new', title: 'Choose a model', text: 'Pick a model already on this computer, or download one recommended for your hardware. When the download finishes, choose Use this downloaded model.', target: '[data-model-quick-setup]', admin: true, open: '/models', kind: 'model' },
  { id: 'model-start', title: 'Start the model server', text: 'A model server runs the model and lets your bots talk to it. Start it here.', target: '[data-model-quick-setup]', admin: true, open: '/models', kind: 'model' },
  { id: 'model-test', title: 'Check that it works', text: 'Send a test message to confirm that your AI answers.', target: '[data-model-quick-setup]', admin: true, open: '/models', kind: 'model' },

  { id: 'bots', title: 'Bot Control', text: 'Click Bot Control to see and manage your bots.', target: '[data-bots-link]', path: '/bots', admin: true },
  { id: 'bot-card', title: 'Bot Control', text: 'Click this bot to open its details.', target: '[data-bot-card]', path: '/bots/', admin: true, page: 'bots', optional: true },
  { id: 'bot-chat', title: 'Start a chat', text: 'Click here to start a private chat with this bot.', target: '[data-bot-open-chat]', path: '/channels/@me/', admin: true, page: 'bot', optional: true },
  { id: 'chat-info', title: 'Start a chat', text: 'Type a message here to talk with your bot. You can give it tasks or ask it questions.', target: 'textarea', admin: true, kind: 'info', optional: true },

  { id: 'direct', title: 'Direct Messages', text: 'Click Direct Messages to open your one-on-one chats or start a new one with a person or a bot.', target: '[data-direct-messages-btn]', panel: '[data-direct-messages-menu]', admin: false },
  { id: 'direct-info', title: 'Direct Messages', text: 'Your one-on-one chats are listed here. Use this menu to open a chat or start a new one.', target: '[data-direct-messages-menu]', admin: false, kind: 'info', keepMenu: true, optional: true },
  { id: 'workspaces', title: 'Workspaces', text: 'Click Workspaces to open workspace management, where you can add, rename, or delete workspaces. Use the plus below the list to add a new workspace.', target: '[data-workspace-current]', panel: '[data-workspace-manager]', admin: false },

  { id: 'tools', title: 'Tools', text: 'Click Tools to open the menu with the rest of HandySwarm.', target: '[data-windows-launcher-btn]', panel: '[data-windows-launcher]', admin: true },
  { id: 'swarm', title: 'Swarm', text: 'Click Swarm to see the computers that share work together.', target: '[data-swarm-link]', path: '/swarm', admin: true, prepare: 'launcher' },
  { id: 'add-computer', title: 'Add a Computer', text: 'Click Add a Computer to see how to connect another computer to your swarm.', target: '[data-add-computer-btn]', panel: '[data-add-computer-modal]', admin: true, page: 'swarm' },
  { id: 'add-computer-info', title: 'Add a Computer', text: 'Follow these instructions to connect another computer. After that, the computers can share work.', target: '[data-add-computer-modal]', admin: true, page: 'swarm', kind: 'info', keepMenu: true, optional: true },

  { id: 'tools-routing', title: 'Tools', text: 'Click Tools again to find Task Routing.', target: '[data-windows-launcher-btn]', panel: '[data-windows-launcher]', admin: true },
  { id: 'routing', title: 'Task Routing', text: 'Click Task Routing to choose how HandySwarm picks a computer and model for each task.', target: '[data-routing-link]', path: '/routing', admin: true, prepare: 'launcher' },
  { id: 'web-bots', title: 'Web Bots', text: 'Web Bots are assistants on other websites that can answer a task.', target: '[data-webbots-settings]', admin: true, page: 'routing', kind: 'info' },
  { id: 'images', title: 'Image generation', text: 'Image generation is where you choose how HandySwarm creates pictures.', target: '[data-image-generation-settings]', admin: true, page: 'routing', kind: 'info' },

  { id: 'settings', title: 'General Settings', text: 'Click the gear to open General Settings, where you can turn Start hidden every time on or off.', target: '[data-general-settings-btn]', panel: '[data-general-settings]', admin: true },
  { id: 'settings-info', title: 'General Settings', text: 'Change general options for HandySwarm here whenever you need to.', target: '[data-general-settings]', admin: true, kind: 'info', keepMenu: true, optional: true },
  { id: 'help', title: 'Help', text: 'Click Help whenever you need answers or want to restart this tour.', target: '[data-help-btn]', panel: '[data-help-modal]', admin: false },
  { id: 'finish', title: 'You are ready', text: 'Ask your AI to help with anything else.', target: '', admin: false, kind: 'final' },
]

export const MODEL_TOUR_IDS = ['model-choice', 'model-existing', 'model-new', 'model-start', 'model-test']

/** The next tour step after an action in the model setup panel. */
export function tourModelNext(current: string, event: string): string | null {
  if (!MODEL_TOUR_IDS.includes(current)) return null
  if (event === 'scan') return 'model-existing'
  if (event === 'setup') return 'model-new'
  if (event === 'chosen') return current === 'model-existing' ? 'model-test' : 'model-start'
  if (event === 'started') return 'model-test'
  if (event === 'tested') return 'bots'
  return null
}

export function tourSteps(limited: boolean): TourStep[] {
  return TOUR_STEPS.filter((s) => !limited || !s.admin)
}

export function findTourTarget(selector: string): HTMLElement | null {
  for (const el of Array.from(document.querySelectorAll<HTMLElement>(selector))) {
    const r = el.getBoundingClientRect()
    if (r.width > 0 && r.height > 0 && !el.hasAttribute('disabled')) return el
  }
  return null
}

export function tourStepOpened(step: TourStep, pathname: string, hasPanel: (selector: string) => boolean): boolean {
  if (step.path) {
    if (step.path.endsWith('/') ? !(pathname.startsWith(step.path) && pathname.length > step.path.length) : pathname !== step.path) return false
  }
  return !step.panel || hasPanel(step.panel)
}

export function shouldStartTour(prefs: unknown): boolean {
  if (!prefs || typeof prefs !== 'object') return false
  const p = prefs as Record<string, unknown>
  return p.feature_tour === ''
}

/** Place the tour card beside the spotlight when possible, always inside the window. */
export function placeTourCard(rect: { left: number; top: number; right: number; bottom: number } | null, width: number, height: number, vw: number, vh: number): { left: number; top: number } {
  const gap = 14
  const clamp = (v: number, max: number) => Math.max(8, Math.min(v, max))
  if (!rect) return { left: clamp((vw - width) / 2, vw - width - 8), top: clamp((vh - height) / 2, vh - height - 8) }
  if (rect.right + gap + width <= vw - 8) return { left: rect.right + gap, top: clamp(rect.top, vh - height - 8) }
  if (rect.left - gap - width >= 8) return { left: rect.left - gap - width, top: clamp(rect.top, vh - height - 8) }
  if (rect.bottom + gap + height <= vh - 8) return { left: clamp(rect.left, vw - width - 8), top: rect.bottom + gap }
  if (rect.top - gap - height >= 8) return { left: clamp(rect.left, vw - width - 8), top: rect.top - gap - height }
  return { left: clamp((vw - width) / 2, vw - width - 8), top: clamp(vh - height - 8, vh - height - 8) }
}

export interface TourStage {
  launcher?: boolean
  closeAll: boolean
}

export function stageTour(stage: TourStage): void {
  window.dispatchEvent(new CustomEvent<TourStage>(TOUR_STAGE, { detail: stage }))
}
