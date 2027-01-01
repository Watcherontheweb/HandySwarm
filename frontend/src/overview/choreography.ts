import type { CubeMood } from './model'

export type IdleAction = 'stroll' | 'inspect' | 'sketch' | 'read' | 'sip' | 'stretch' | 'tinker' | 'stargaze' | 'celebrate' | 'tend'
export type TaskAction = 'coding' | 'thinking' | 'researching' | 'creating' | 'heavy-load' | 'resting'
export type LifeAction = IdleAction | TaskAction

export const IDLE_ACTIONS: IdleAction[] = ['stroll', 'inspect', 'sketch', 'read', 'sip', 'stretch', 'tinker', 'stargaze', 'celebrate', 'tend']
export const TASK_ACTIONS: TaskAction[] = ['coding', 'thinking', 'researching', 'creating', 'heavy-load', 'resting']

export const ACTION_LABEL: Record<LifeAction, string> = {
  stroll: 'Strolling across the floor',
  inspect: 'Inspecting a nearby prop',
  sketch: 'Sketching quietly',
  tend: 'Tending a little sprout',
  read: 'Reading by the hearth',
  sip: 'Sipping a warm drink',
  stretch: 'Stretching and hopping',
  tinker: 'Tinkering with gears',
  stargaze: 'Looking up at the room',
  celebrate: 'Doing a happy little hop',
  coding: 'Building and typing',
  thinking: 'Thinking it through',
  researching: 'Researching',
  creating: 'Making something new',
  'heavy-load': 'Working very hard',
  resting: 'Resting quietly',
}

function hash(text: string): number {
  let h = 2166136261
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return h >>> 0
}

export function cubeOffset(id: string): number {
  return hash(id) % 9
}

export function taskAction(mood: CubeMood, activity: string, loadPct?: number): TaskAction | null {
  if (mood === 'offline' || mood === 'resting') return 'resting'
  if (mood === 'hot' || (loadPct != null && loadPct >= 80)) return 'heavy-load'
  if (mood !== 'working' && mood !== 'stalled') return null
  const text = (activity || '').toLowerCase()
  if (/research|search|scan|look up/.test(text)) return 'researching'
  if (/creat|image|art|draw|design|paint/.test(text)) return 'creating'
  if (/think|reason|plan|ponder/.test(text)) return 'thinking'
  if (mood === 'stalled') return 'thinking'
  return 'coding'
}

export function lifeAction(id: string, tick: number, mood: CubeMood, activity: string, loadPct?: number): LifeAction {
  const task = taskAction(mood, activity, loadPct)
  if (task) return task
  const offset = cubeOffset(id)
  return IDLE_ACTIONS[(tick + offset) % IDLE_ACTIONS.length]
}

export function strollLeft(id: string, tick: number): string {
  const spots = ['14%', '28%', '42%', '34%', '20%']
  return spots[(tick + cubeOffset(id)) % spots.length]
}
