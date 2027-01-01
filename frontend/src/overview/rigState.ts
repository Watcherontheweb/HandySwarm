import type { CubeMood } from './model'
import type { LifeAction } from './choreography'

export type RigState = 'idle' | 'thinking' | 'working' | 'heavy' | 'sleeping' | 'error' | 'greet' | 'benchmark'

export function isBenchmarking(workload?: string, activity?: string): boolean {
  if (workload === 'benchmarking') return true
  return /benchmark/i.test(activity || '')
}

export function rigStateFor(mood: CubeMood, greet: boolean, life: LifeAction | undefined, workload?: string, activity?: string): RigState {
  if (mood === 'error') return 'error'
  if (mood === 'offline') return 'sleeping'
  if (greet) return 'greet'
  if (mood === 'resting') return 'idle'
  if (isBenchmarking(workload, activity)) return 'benchmark'
  if (mood === 'hot' || life === 'heavy-load') return 'heavy'
  if (mood === 'stalled' || life === 'thinking') return 'thinking'
  if (mood === 'working') return 'working'
  return 'idle'
}
