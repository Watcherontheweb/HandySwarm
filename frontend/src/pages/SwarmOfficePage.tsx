import { useCallback, useEffect, useMemo, useState } from 'react'
import AddComputerModal from '../components/AddComputerModal'
import { api, BACKEND } from '../lib/api'
import { fetchEngines } from '../lib/nodeEnginesApi'
import { fetchSwarmOverview, type SwarmOverviewMachine, type SwarmOverviewResponse } from '../lib/nodeSwarmOverviewApi'
import OverviewWorld from '../overview/OverviewWorld'
import OverviewSetup from '../components/OverviewSetup'
import { overviewNeedsModel } from '../lib/overviewSetup'
import { fetchModelServers } from '../lib/modelServersApi'
import { fetchModelDownloads } from '../lib/modelDownloadsApi'
import { buildCubes, resolveMonitorViewMode, type CloudSource } from '../overview/model'
import { useStore } from '../store'

/** The monitoring page. Its only view mode is Overview, the living-cube view. */
const EMPTY_MACHINES: SwarmOverviewMachine[] = []

export default function SwarmOfficePage() {
  const jobs = useStore((s) => s.jobs)
  const mode = resolveMonitorViewMode()

  const [overview, setOverview] = useState<SwarmOverviewResponse | null>(null)
  const [clouds, setClouds] = useState<CloudSource[]>([])
  const [addOpen, setAddOpen] = useState(false)
  const [setupState, setSetupState] = useState<'loading' | 'needed' | 'ready'>(BACKEND === 'go' ? 'loading' : 'ready')

  const refresh = useCallback(async () => {
    let ov: SwarmOverviewResponse | null = null
    try {
      ov = await fetchSwarmOverview()
      setOverview(ov)
      const local = ov.machines?.find((m) => m.local)
      if (BACKEND === 'go' && local) {
        const [engines, servers, downloads] = await Promise.all([
          fetchEngines().catch(() => null),
          fetchModelServers().catch(() => null),
          fetchModelDownloads().catch(() => null),
        ])
        const downloaded = (downloads?.downloads ?? []).some((d) => d.status === 'verified')
        setSetupState(overviewNeedsModel(local, engines, servers, downloaded) ? 'needed' : 'ready')
      } else setSetupState('ready')
    } catch {
      setSetupState((old) => old === 'loading' ? 'ready' : old)
    }
    try {
      const [engines, paid] = await Promise.all([
        fetchEngines().catch(() => null),
        api.get<{ paid_engines?: Array<{ id: string; name?: string }> }>('/engines/paid').catch(() => null),
      ])
      const paidIds = new Set((paid?.paid_engines ?? []).map((p) => p.id))
      const reach = new Map<string, boolean>()
      for (const m of ov?.machines ?? []) for (const eng of m.engines ?? []) {
        reach.set(eng.id, eng.reachable)
      }
      const list: CloudSource[] = (engines?.engines ?? [])
        .filter((e) => e.custom || paidIds.has(e.id))
        .map((e) => ({ id: e.id, name: e.name, endpoint: e.endpoint, paid: paidIds.has(e.id), reachable: reach.has(e.id) ? reach.get(e.id) : undefined }))
      for (const p of paid?.paid_engines ?? []) if (!list.some((e) => e.id === p.id)) list.push({ id: p.id, name: p.name || p.id, paid: true })
      setClouds(list)
    } catch { /* ignore */ }
  }, [])

  useEffect(() => {
    void refresh()
    const id = window.setInterval(() => { void refresh() }, 3_000)
    return () => window.clearInterval(id)
  }, [refresh])

  const machines: SwarmOverviewMachine[] = overview?.machines ?? EMPTY_MACHINES
  const activeJobs = useMemo(
    () => Object.values(jobs).filter((j) => j.status === 'active' || j.status === 'running' || j.status === 'queued'),
    [jobs],
  )
  const cubes = useMemo(() => {
    const built = buildCubes(machines, clouds)
    if (activeJobs.length === 0) return built
    return built.map((c) => (c.local && c.mood === 'idle' ? { ...c, mood: 'working' as const, workload: 'busy', activity: 'Answering a live reply' } : c))
  }, [machines, clouds, activeJobs.length])

  if (setupState === 'loading') {
    return <div className="ov-page flex-1 min-w-0 min-h-0 overflow-hidden bg-black" data-monitor-mode={mode.id} />
  }
  if (setupState === 'needed') {
    const others = cubes.filter((c) => !c.local)
    return (
      <div className="ov-page flex-1 min-w-0 min-h-0 flex flex-col bg-bg-0" style={{ overflowY: 'auto' }} data-monitor-mode={mode.id}>
        <div className="flex-1 flex items-center justify-center p-4">
          <OverviewSetup />
        </div>
        {others.length > 0 && <div style={{ minHeight: 420, display: 'flex' }} className="flex-1"><OverviewWorld cubes={others} /></div>}
      </div>
    )
  }

  return (
    <div className="ov-page flex-1 min-w-0 min-h-0 overflow-hidden bg-black" data-monitor-mode={mode.id} data-overview-fullbleed>
      <OverviewWorld cubes={cubes} />
      {addOpen && <AddComputerModal onClose={() => { setAddOpen(false); void refresh() }} />}
    </div>
  )
}
