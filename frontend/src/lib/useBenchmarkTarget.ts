import { useEffect, useRef, useState } from 'react'
import { fetchEngineModels, fetchEngines } from './nodeEnginesApi'

function isLoopback(endpoint: string): boolean {
  try {
    const u = new URL(endpoint)
    return (u.protocol === 'http:' || u.protocol === 'https:') && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)
  } catch {
    return false
  }
}

/** Start benchmark forms with the local engine chosen in Model Library, without replacing anything the user typed. */
export function useBenchmarkTarget() {
  const [endpoint, setEndpoint] = useState('http://127.0.0.1:8080')
  const [model, setModel] = useState('')
  const touched = useRef({ endpoint: false, model: false })

  useEffect(() => {
    let active = true
    void (async () => {
      try {
        const params = new URLSearchParams(window.location.search)
        const requestedEndpoint = params.get('endpoint') ?? ''
        if (requestedEndpoint && isLoopback(requestedEndpoint)) {
          if (!touched.current.endpoint) setEndpoint(requestedEndpoint)
          if (!touched.current.model) setModel(params.get('model') ?? '')
          return
        }
        const config = await fetchEngines()
        const engine = config?.engines?.find((e) => e.id === config.selected)
        if (!active || !engine || !engine.endpoint || !isLoopback(engine.endpoint)) return
        if (!touched.current.endpoint) setEndpoint(engine.endpoint)
        const result = await fetchEngineModels(engine.id)
        if (!active || !result?.reachable || result.endpoint !== engine.endpoint) return
        const models = (result.models ?? []).filter((m) => typeof m === 'string' && m.trim() !== '')
        if (!touched.current.endpoint && !touched.current.model && models.length === 1) setModel(models[0])
      } catch {
        // Manual entry remains available when no engine is configured or an older node has no engine API.
      }
    })()
    return () => { active = false }
  }, [])

  return {
    endpoint,
    model,
    setEndpoint: (value: string) => { touched.current.endpoint = true; setEndpoint(value) },
    setModel: (value: string) => { touched.current.model = true; setModel(value) },
  }
}
