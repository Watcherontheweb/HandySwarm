import { readableMessage, readableValue } from '../lib/displayLabels'
import { isWindowsClient } from '../lib/platform'
import { Check, Code2, Copy, HeartPulse, Pencil, Plus, ShieldCheck, Terminal, Trash2, Globe } from '../lib/icons'
import { useState } from 'react'
import type { DockByoaAgent, DockByoaConfig, DockByoaHealth, DockCustomAgentMode } from '../lib/nodeDockApi'

export interface BringYourOwnAgentPanelProps {
  agents: DockByoaAgent[]
  modelEndpointAddr?: string
  busy: boolean
  healthById: Record<string, DockByoaHealth>
  onRegister?: (req: DockByoaConfig) => void
  onUpdate?: (id: string, req: DockByoaConfig) => void
  onRemove?: (id: string) => void
  onCheckHealth?: (id: string) => void
  t: (s: string) => string
}

export default function BringYourOwnAgentPanel({
  agents,
  modelEndpointAddr,
  busy,
  healthById,
  onRegister,
  onUpdate,
  onRemove,
  onCheckHealth,
  t,
}: BringYourOwnAgentPanelProps) {
  const [editingId, setEditingId] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [mode, setMode] = useState<DockCustomAgentMode>('http')
  const [endpoint, setEndpoint] = useState('http://127.0.0.1:9100')
  const [healthPath, setHealthPath] = useState('/health')
  const [apiPrefix, setApiPrefix] = useState('')
  const [command, setCommand] = useState('')
  const [argsText, setArgsText] = useState('')
  const [workDir, setWorkDir] = useState('')
  const [notes, setNotes] = useState('')
  const [instructions, setInstructions] = useState('')
  const [copied, setCopied] = useState(false)

  const modelBaseUrl = modelEndpointAddr
    ? 'http://' + modelEndpointAddr + '/v1'
    : 'http://127.0.0.1:18788/v1'

  const snippet = [
    '# ' + t('Point your local agent at HandySwarm (OpenAI-compatible loopback API):'),
    isWindowsClient() ? "$env:OPENAI_BASE_URL = '" + modelBaseUrl + "'" : 'OPENAI_BASE_URL="' + modelBaseUrl + '"',
    '# ' + t('Chat completions') + ': POST ' + modelBaseUrl + '/chat/completions',
  ].join('\n')

  const resetForm = () => {
    setEditingId(null)
    setName('')
    setMode('http')
    setEndpoint('http://127.0.0.1:9100')
    setHealthPath('/health')
    setApiPrefix('')
    setCommand('')
    setArgsText('')
    setWorkDir('')
    setNotes('')
    setInstructions('')
  }

  const startEdit = (agent: DockByoaAgent) => {
    setEditingId(agent.id)
    setName(agent.name)
    setMode(agent.mode)
    setEndpoint(agent.endpoint ?? 'http://127.0.0.1:9100')
    setHealthPath(agent.health_path ?? '/health')
    setApiPrefix(agent.api_path_prefix ?? '')
    setCommand(agent.command ?? '')
    setArgsText((agent.args ?? []).join(', '))
    setWorkDir(agent.work_dir ?? '')
    setNotes(agent.notes ?? '')
    setInstructions(agent.instructions ?? '')
  }

  const canSubmit = name.trim().length > 0 && (mode === 'http' ? endpoint.trim().length > 0 : command.trim().length > 0)

  const handleSubmit = () => {
    if (!canSubmit) return
    const payload: DockByoaConfig = {
      name: name.trim(),
      mode,
      notes: notes.trim() || undefined,
      instructions: instructions.trim() || undefined,
    }
    if (mode === 'http') {
      payload.endpoint = endpoint.trim()
      payload.health_path = healthPath.trim() || '/health'
      if (apiPrefix.trim()) payload.api_path_prefix = apiPrefix.trim()
    } else {
      payload.command = command.trim()
      const parsedArgs = argsText.split(',').map((s) => s.trim()).filter(Boolean)
      if (parsedArgs.length > 0) payload.args = parsedArgs
      if (workDir.trim()) payload.work_dir = workDir.trim()
    }
    if (editingId) {
      onUpdate?.(editingId, payload)
    } else {
      onRegister?.(payload)
    }
    resetForm()
  }

  const copySnippet = () => {
    try {
      void navigator.clipboard?.writeText(snippet)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setCopied(false)
    }
  }

  return (
    <section
      id="byoa-dock-section"
      data-byoa-section
      className="rounded-xl border-2 border-accent/40 bg-bg-1 p-5 space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Code2 size={18} className="text-accent" />
            <h2 className="text-base font-semibold text-text-0">
              {t('Bring Your Own Agent')}
            </h2>
            <span className="rounded-full bg-accent/15 px-2.5 py-0.5 text-xs font-medium text-accent">
              {t('No Hermes or OpenClaw required')}
            </span>
          </div>
          <p className="text-xs text-text-2 max-w-3xl">
            {t('Write your own local agent in Python, Node, Go, or any language and plug it straight into HandySwarm. Connect a loopback HTTP server or a local script/program—HandySwarm supplies the local model API while keeping hard runtime safety guardrails enforced underneath.')}
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-success/30 bg-success/10 px-3 py-1 text-xs font-medium text-success">
          <ShieldCheck size={14} />
          {t('Immutable Safety Hooks Active')}
        </span>
      </div>

      {/* Copyable Local Model API snippet */}
      <div className="rounded-lg border border-line bg-bg-2 p-3.5 space-y-2" data-byoa-model-snippet>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-medium text-text-0">
            {t('Local Model API for Your Agent')}
            <span className="ml-2 font-mono text-accent">{modelBaseUrl}</span>
          </div>
          <button
            type="button"
            onClick={copySnippet}
            data-byoa-copy-snippet
            className="inline-flex items-center gap-1.5 rounded-md border border-line bg-bg-1 px-2.5 py-1 text-xs font-medium text-text-1 hover:bg-bg-3"
          >
            {copied ? <Check size={13} className="text-success" /> : <Copy size={13} />}
            {copied ? t('Copied') : t('Copy Snippet')}
          </button>
        </div>
        <pre className="overflow-x-auto rounded bg-bg-1 px-3 py-2 text-xs font-mono text-text-1">{snippet}</pre>
      </div>

      {/* Add / Edit Your Own Agent form */}
      <div className="rounded-xl border border-line bg-bg-2 p-4 space-y-4" data-byoa-form>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold text-text-0">
            {editingId ? t('Edit Custom Agent') : t('Add Your Own Agent')}
          </div>
          <div className="flex gap-2" role="radiogroup" aria-label={t('Connection Mode')}>
            <button
              type="button"
              onClick={() => setMode('http')}
              data-byoa-mode="http"
              className={'inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ' + (mode === 'http' ? 'border-accent bg-accent text-white' : 'border-line bg-bg-1 text-text-1 hover:bg-bg-3')}
            >
              <Globe size={13} />
              {t('Local HTTP Server')}
            </button>
            <button
              type="button"
              onClick={() => setMode('cli')}
              data-byoa-mode="cli"
              className={'inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ' + (mode === 'cli' ? 'border-accent bg-accent text-white' : 'border-line bg-bg-1 text-text-1 hover:bg-bg-3')}
            >
              <Terminal size={13} />
              {t('Local Script / Program')}
            </button>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <label className="block text-xs text-text-2">
            {t('Agent Name')}
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('e.g. My Research Helper')}
              data-byoa-name
              className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-0"
            />
          </label>

          {mode === 'http' ? (
            <>
              <label className="block text-xs text-text-2">
                {t('Loopback Endpoint')}
                <input
                  type="text"
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  placeholder="http://127.0.0.1:9100"
                  data-byoa-endpoint
                  className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-mono text-text-0"
                />
              </label>
              <label className="block text-xs text-text-2">
                {t('Health Check Path')}
                <input
                  type="text"
                  value={healthPath}
                  onChange={(e) => setHealthPath(e.target.value)}
                  placeholder="/health"
                  data-byoa-health-path
                  className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-mono text-text-0"
                />
              </label>
              <label className="block text-xs text-text-2">
                {t('API Path Prefix (optional)')}
                <input
                  type="text"
                  value={apiPrefix}
                  onChange={(e) => setApiPrefix(e.target.value)}
                  placeholder="/v1"
                  data-byoa-api-prefix
                  className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-mono text-text-0"
                />
              </label>
            </>
          ) : (
            <>
              <label className="block text-xs text-text-2">
                {t('Command / Executable')}
                <input
                  type="text"
                  value={command}
                  onChange={(e) => setCommand(e.target.value)}
                  placeholder={isWindowsClient() ? t('e.g. python or the full path to my-agent.exe') : t('e.g. python3 or /path/to/my-agent')}
                  data-byoa-command
                  className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-mono text-text-0"
                />
              </label>
              <label className="block text-xs text-text-2">
                {t('Arguments (optional, comma-separated)')}
                <input
                  type="text"
                  value={argsText}
                  onChange={(e) => setArgsText(e.target.value)}
                  placeholder={t('e.g. my_agent.py, --port, 9100')}
                  data-byoa-args
                  className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-mono text-text-0"
                />
              </label>
              <label className="block text-xs text-text-2">
                {t('Working Directory (optional)')}
                <input
                  type="text"
                  value={workDir}
                  onChange={(e) => setWorkDir(e.target.value)}
                  placeholder={isWindowsClient() ? t('Full path to the agent folder') : t('e.g. /path/to/agent-folder')}
                  data-byoa-workdir
                  className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs font-mono text-text-0"
                />
              </label>
            </>
          )}

          <label className="block text-xs text-text-2">
            {t('Notes (optional)')}
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={t('What this agent does')}
              data-byoa-notes
              className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-0"
            />
          </label>
          <label className="block text-xs text-text-2">
            {t('Prompt Instructions (optional)')}
            <input
              type="text"
              value={instructions}
              onChange={(e) => setInstructions(e.target.value)}
              placeholder={t('Plain-English guidance for this agent')}
              data-byoa-instructions
              className="mt-1 w-full rounded-lg border border-line bg-bg-1 px-3 py-2 text-xs text-text-0"
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs text-text-2">
            {mode === 'http'
              ? t('Loopback addresses only (127.0.0.1 / localhost). External URLs are blocked by default.')
              : t('Direct executable only—never wrapped in sh -c. Health check runs a safe non-executing dry-run.')}
          </span>
          <div className="flex gap-2">
            {editingId && (
              <button
                type="button"
                disabled={busy}
                onClick={resetForm}
                className="rounded-lg border border-line px-3 py-2 text-xs font-medium text-text-1 hover:bg-bg-3"
              >
                {t('Cancel')}
              </button>
            )}
            <button
              type="button"
              disabled={busy || !canSubmit}
              onClick={handleSubmit}
              data-byoa-submit
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
            >
              <Plus size={14} />
              {editingId ? t('Save Custom Agent') : t('Add Your Own Agent')}
            </button>
          </div>
        </div>
      </div>

      {/* Registered BYOA custom agents */}
      <div className="space-y-2.5" data-byoa-list>
        <div className="text-sm font-semibold text-text-0">
          {t('Your Registered Custom Agents')} ({agents.length})
        </div>
        {agents.length === 0 ? (
          <p className="text-xs text-text-2">
            {t('No custom agents added yet. Add a local HTTP server or script above to dock your own agent alongside Hermes and OpenClaw.')}
          </p>
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {agents.map((agent) => {
              const health = healthById[agent.id]
              return (
                <div
                  key={agent.id}
                  data-byoa-card={agent.id}
                  className="rounded-xl border border-line bg-bg-2 p-4 flex flex-col justify-between gap-3"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-sm text-text-0">{agent.name}</span>
                        <code className="rounded bg-bg-3 px-1.5 py-0.5 text-xs text-text-1">{agent.id}</code>
                      </div>
                      <span className="rounded-full bg-bg-3 px-2.5 py-0.5 text-xs font-medium text-text-1">
                        {agent.mode === 'http' ? t('Local HTTP') : t('Local Script')}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-text-1 break-all">
                      {agent.mode === 'http'
                        ? (agent.endpoint ?? '') + (agent.health_path ?? '/health')
                        : [agent.command, ...(agent.args ?? [])].filter(Boolean).join(' ')}
                    </div>
                    {agent.notes && <p className="text-xs text-text-2">{agent.notes}</p>}
                    <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                      <span className="inline-flex items-center gap-1 rounded-full bg-success/10 px-2 py-0.5 text-success">
                        <ShieldCheck size={12} />
                        {t('Hooks enforced')} ({agent.enforced_hooks?.length ?? 0})
                      </span>
                      {health && (
                        <span
                          data-byoa-health-badge={agent.id}
                          className={'rounded-full px-2 py-0.5 font-medium ' + (health.healthy ? 'bg-success/15 text-success' : 'bg-danger/15 text-danger')}
                        >
                          {readableValue(health.status)}: {readableMessage(health.detail)}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onCheckHealth?.(agent.id)}
                      data-byoa-health={agent.id}
                      className="inline-flex items-center gap-1 rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                    >
                      <HeartPulse size={13} />
                      {t('Test Connection')}
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => startEdit(agent)}
                      data-byoa-edit={agent.id}
                      className="inline-flex items-center gap-1 rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs font-medium text-text-1 hover:bg-bg-3 disabled:opacity-50"
                    >
                      <Pencil size={13} />
                      {t('Edit')}
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onRemove?.(agent.id)}
                      data-byoa-remove={agent.id}
                      className="inline-flex items-center gap-1 rounded-lg border border-danger/30 bg-danger/10 px-2.5 py-1.5 text-xs font-medium text-danger hover:bg-danger/20 disabled:opacity-50"
                    >
                      <Trash2 size={13} />
                      {t('Remove')}
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </section>
  )
}

