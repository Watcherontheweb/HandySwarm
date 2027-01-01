export interface ModelLine {
  assignment: string
  label?: string
}
export interface ModelLinesServer {
  id: string
  name: string
  computer?: string
  remote?: boolean
  main?: boolean
  managed: boolean
  status: string
  lines: number
  context_per_line: number
  total_context: number
  configured?: boolean
  revision: number
  pending_lines?: number
  restarting?: boolean
  error?: string
  assignments: ModelLine[]
}
export interface ModelLineTarget {
  id: string
  name: string
  kind: 'bot' | 'person'
  required_context?: number
  disabled?: boolean
}
export interface ModelLinesData {
  servers: ModelLinesServer[]
  targets: ModelLineTarget[]
  can_manage: boolean
}

export function maxModelLines(total: number): number {
  return Math.max(1, Math.min(8, Math.floor(total / 512)))
}

export function lineSizeParts(tokens: number): { tokens: string; pages: number } {
  const k = tokens >= 1024 ? Math.round((tokens / 1024) * 10) / 10 : 0
  return { tokens: tokens >= 1024 ? k + 'K' : String(Math.max(0, tokens)), pages: Math.max(tokens > 0 ? 1 : 0, Math.round(tokens / (48000 / 90))) }
}

export function removedAssignments(s: ModelLinesServer, count: number): ModelLine[] {
  return (s.assignments ?? []).slice(count).filter((a) => !!a.assignment)
}

export function splitWarnings(s: ModelLinesServer, count: number, targets: ModelLineTarget[]): { small: boolean; bots: ModelLineTarget[]; size: number } {
  const size = count > 0 ? Math.floor(s.total_context / count) : 0
  const bots: ModelLineTarget[] = []
  for (const a of (s.assignments ?? []).slice(0, count)) {
    const target = targets.find((x) => x.id === a.assignment)
    if (target && (target.required_context ?? 0) > size && !bots.some((b) => b.id === target.id)) bots.push(target)
  }
  return { small: size < 8000, bots, size }
}
