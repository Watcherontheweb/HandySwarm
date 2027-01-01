import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { Link } from '../lib/router'
import { useStore } from '../store'
import { LEAD_MODEL_LABEL, SWARM_CHAT_LABEL } from '../lib/swarmChat'
import { browserSpeechAvailable, speakAloud, stopSpeaking } from '../lib/speakback'
import {
  Brain, Check, Copy, EyeOff, FolderKanban, Mic, MicOff, PanelLeft, Paperclip,
  Pencil, Plus, RefreshCw, Search, Square, Trash2, Volume2, VolumeX, X,
} from '../lib/icons'

type Model = { id: string; model: string; machine: string }
type Attachment = {
  name: string
  mime: string
  size: number
  kind: 'image' | 'text'
  text?: string
  data_url?: string
}
type Turn = {
  id: string
  prompt: string
  answer?: string
  thinking?: string
  status: 'working' | 'done' | 'failed' | 'canceled'
  phase?: string
  error?: string
  category?: string
  capability?: string
  job_id?: string
  models?: string[]
  mode?: string
  effort?: 'auto' | 'fast' | 'deep'
  attachments?: Attachment[]
  private?: boolean
  created_at?: string
}
type ConvSummary = {
  id: string
  title: string
  workspace_id?: string
  created_at: string
  updated_at: string
  turn_count: number
  preview?: string
  search_text?: string
}
type State = {
  configured: boolean
  model: string
  models: Model[]
  conversations: ConvSummary[]
  active_id: string
  workspace_id?: string
  turns: Turn[]
  busy: boolean
}

const base = '/node/v1/swarm/chat'
const MAX_FILES = 4
const MAX_TEXT_BYTES = 128 * 1024
const MAX_IMAGE_BYTES = 3.5 * 1024 * 1024

function formatBytes(n: number): string {
  if (n < 1024) return n + ' B'
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB'
  return (n / (1024 * 1024)).toFixed(1) + ' MB'
}

function readFileAsDataURL(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(String(r.result || ''))
    r.onerror = () => reject(new Error('Could not read file'))
    r.readAsDataURL(file)
  })
}

export default function SwarmChatPage() {
  const t = useT()
  const guilds = useStore((s) => s.guilds)
  const workspaces = useMemo(() => Object.values(guilds), [guilds])

  const [state, setState] = useState<State | null>(null)
  const [models, setModels] = useState<Model[]>([])
  const [draft, setDraft] = useState('')
  const [choice, setChoice] = useState('')
  const [changingLead, setChangingLead] = useState(false)
  const [mode, setMode] = useState('auto')
  const [effort, setEffort] = useState<'auto' | 'fast' | 'deep'>('auto')
  const [isPrivate, setIsPrivate] = useState(false)
  const [attachments, setAttachments] = useState<Attachment[]>([])
  const [historyOpen, setHistoryOpen] = useState(true)
  const [search, setSearch] = useState('')
  const [renamingId, setRenamingId] = useState<string | null>(null)
  const [renameText, setRenameText] = useState('')
  const [editingTurnId, setEditingTurnId] = useState<string | null>(null)
  const [editText, setEditText] = useState('')
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [dragging, setDragging] = useState(false)

  // Voice dictation + Voice mode
  const [listening, setListening] = useState(false)
  const [voiceMode, setVoiceMode] = useState(false)
  const [voiceHint, setVoiceHint] = useState<string | null>(null)
  const mediaRecRef = useRef<MediaRecorder | null>(null)
  const chunksRef = useRef<Blob[]>([])
  const lastSpokenRef = useRef<string>('')

  const fileInputRef = useRef<HTMLInputElement>(null)
  const endRef = useRef<HTMLDivElement>(null)
  const activeConvRef = useRef<string>('')
  const isPrivateRef = useRef<boolean>(false)
  activeConvRef.current = state?.active_id ?? ''
  isPrivateRef.current = isPrivate

  const queryFor = (full: boolean, convId?: string, priv?: boolean) => {
    const p = new URLSearchParams()
    if (!full) p.set('history', '1')
    if (priv) p.set('private', '1')
    else if (convId) p.set('conv', convId)
    const qs = p.toString()
    return base + (qs ? '?' + qs : '')
  }

  const load = async (full: boolean, convId?: string, priv?: boolean) => {
    const usePriv = priv !== undefined ? priv : isPrivateRef.current
    const useConv = convId !== undefined ? convId : activeConvRef.current
    const s = await api.get<State>(queryFor(full, useConv, usePriv))
    setState(s)
    if (full) setModels(s.models ?? [])
  }

  useEffect(() => {
    let alive = true
    api.get<State>(base).then((s) => {
      if (!alive) return
      setState(s)
      setModels(s.models ?? [])
    }).catch((e: Error) => { if (alive) setError(e.message) })
    return () => { alive = false; stopSpeaking() }
  }, [])

  const running = !!state && (state.busy || state.turns.some((x) => x.status === 'working'))
  useEffect(() => {
    if (!running) return
    let alive = true
    let timer: number | undefined
    const tick = async () => {
      try {
        const s = await api.get<State>(queryFor(false, activeConvRef.current, isPrivateRef.current))
        if (alive) setState(s)
      } catch (e) {
        if (alive) setError((e as Error).message)
      }
      if (alive) timer = window.setTimeout(() => void tick(), 900)
    }
    timer = window.setTimeout(() => void tick(), 900)
    return () => { alive = false; if (timer !== undefined) window.clearTimeout(timer) }
  }, [running])

  // Auto-speak completed reply in Voice mode
  useEffect(() => {
    if (!voiceMode || !state?.turns.length) return
    const last = state.turns[state.turns.length - 1]
    if (last.status === 'done' && last.answer && lastSpokenRef.current !== last.id) {
      lastSpokenRef.current = last.id
      void speakAloud(last.answer).then((res) => {
        if (res === 'no-voice') {
          setVoiceHint(t('No voice output is set up yet. Configure a voice on the Voice page.'))
        }
      })
    }
  }, [voiceMode, state?.turns, t])

  const count = state?.turns.length ?? 0
  useEffect(() => { if (count > 0) endRef.current?.scrollIntoView({ block: 'end' }) }, [count, running])

  const act = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try { await fn() } catch (e) { setError((e as Error).message) }
    setBusy(false)
  }

  const saveLeadModel = () => act(async () => {
    if (!choice) return
    await api.post(base + '/model', { id: choice })
    await load(true)
    setChangingLead(false)
    setChoice('')
  })

  const newChat = () => act(async () => {
    stopSpeaking()
    setEditingTurnId(null)
    setAttachments([])
    if (isPrivate) {
      await api.post(base + '/private/clear', {})
      await load(false, '', true)
      return
    }
    const res = await api.post<{ active_id: string }>(base + '/conversations', {})
    await load(false, res.active_id, false)
  })

  const openConv = (id: string) => act(async () => {
    stopSpeaking()
    setEditingTurnId(null)
    setIsPrivate(false)
    await load(false, id, false)
  })

  const saveRename = (id: string) => act(async () => {
    const title = renameText.trim()
    if (!title) { setRenamingId(null); return }
    await api.post(base + '/conversations/rename', { id, title })
    setRenamingId(null)
    setRenameText('')
    await load(false)
  })

  const deleteConv = (id: string) => act(async () => {
    const res = await api.post<{ active_id: string }>(base + '/conversations/delete', { id })
    await load(false, res.active_id, false)
  })

  const linkWorkspace = (workspaceId: string) => act(async () => {
    if (isPrivate) return
    let convId = state?.active_id || ''
    if (!convId) {
      const created = await api.post<{ active_id: string }>(base + '/conversations', { workspace_id: workspaceId })
      convId = created.active_id
    } else {
      await api.post(base + '/conversations/workspace', { id: convId, workspace_id: workspaceId })
    }
    await load(false, convId, false)
  })

  const togglePrivate = () => act(async () => {
    stopSpeaking()
    const next = !isPrivate
    setIsPrivate(next)
    setEditingTurnId(null)
    await load(false, next ? '' : state?.active_id, next)
  })

  const addFiles = async (files: FileList | File[]) => {
    setError('')
    const list = Array.from(files)
    if (!list.length) return
    const next: Attachment[] = [...attachments]
    for (const f of list) {
      if (next.length >= MAX_FILES) {
        setError(t('Attach up to 4 files per message.'))
        break
      }
      const isImg = f.type.startsWith('image/') || /\.(png|jpe?g|webp|gif)$/i.test(f.name)
      if (isImg) {
        if (f.size > MAX_IMAGE_BYTES) {
          setError(t('Image is too large (max 3.5 MB).'))
          continue
        }
        try {
          const data_url = await readFileAsDataURL(f)
          next.push({ name: f.name, mime: f.type || 'image/png', size: f.size, kind: 'image', data_url })
        } catch {
          setError(t('Could not read file.'))
        }
      } else {
        if (f.size > MAX_TEXT_BYTES) {
          setError(t('File is too large (max 128 KB of text).'))
          continue
        }
        try {
          const text = await f.text()
          next.push({ name: f.name, mime: f.type || 'text/plain', size: f.size, kind: 'text', text })
        } catch {
          setError(t('Could not read file.'))
        }
      }
    }
    setAttachments(next)
  }

  const sendPrompt = (promptText: string, atts: Attachment[], replaceTurnId?: string) => {
    const prompt = promptText.trim()
    if ((!prompt && atts.length === 0) || busy || running) return
    void act(async () => {
      const res = await api.post<{ conv_id?: string }>(base + '/send', {
        prompt,
        conv_id: isPrivate ? '' : (state?.active_id || ''),
        model_id: mode,
        effort,
        private: isPrivate,
        replace_turn_id: replaceTurnId || '',
        attachments: atts,
      })
      if (!replaceTurnId) {
        setDraft('')
        setAttachments([])
      }
      setEditingTurnId(null)
      await load(false, isPrivate ? '' : (res.conv_id || state?.active_id || ''), isPrivate)
    })
  }

  const stopRunning = () => {
    const working = state?.turns.find((x) => x.status === 'working')
    if (!working) return
    void api.post(base + '/cancel', { id: working.id }).then(() => load(false)).catch((e: Error) => setError(e.message))
  }

  const copyText = (id: string, text: string) => {
    if (!navigator.clipboard?.writeText) return
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedId(id)
      window.setTimeout(() => setCopiedId((cur) => cur === id ? null : cur), 1500)
    }).catch(() => {})
  }

  // Voice dictation wired to /node/v1/voice/transcribe
  const transcribeBlob = async (blob: Blob) => {
    try {
      const res = await fetch('/api/node/v1/voice/transcribe', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Skein-Request': '1', 'Content-Type': blob.type || 'audio/webm' },
        body: blob,
      })
      const data = await res.json().catch(() => ({})) as { text?: string; error?: string; detail?: string }
      if (!res.ok) {
        setVoiceHint(t('Speech-to-text failed ({reason}). Please type your message.', { reason: data.detail || data.error || String(res.status) }))
        return
      }
      const spoken = (data.text ?? '').trim()
      if (!spoken) {
        setVoiceHint(t('Speech-to-text finished but did not hear any words. Try again, speaking closer to the microphone.'))
        return
      }
      setDraft((prev) => (prev.trim() ? prev.trim() + ' ' + spoken : spoken))
      setVoiceHint(null)
    } catch (e) {
      setVoiceHint(t('Could not reach this household’s server to turn the recording into text ({reason}). Please type your message.', { reason: (e as Error).message || 'network error' }))
    }
  }

  const toggleMic = async () => {
    setVoiceHint(null)
    if (listening) {
      const mr = mediaRecRef.current
      if (mr && mr.state !== 'inactive') mr.stop()
      setListening(false)
      return
    }
    try {
      const cfg = await api.get<{ stt_endpoint?: string; stt_engine?: string }>('/node/v1/voice/config')
      if (cfg.stt_engine !== 'tinyasr' && !(cfg.stt_endpoint ?? '').trim()) {
        setVoiceHint(t('Voice typing is not set up yet. Configure speech-to-text on the Voice page.'))
        return
      }
    } catch {
      setVoiceHint(t('Voice typing is not set up yet. Configure speech-to-text on the Voice page.'))
      return
    }
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      setVoiceHint(t('This browser cannot record from a microphone. Please type your message.'))
      return
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true })
      chunksRef.current = []
      const mr = new MediaRecorder(stream)
      mediaRecRef.current = mr
      mr.ondataavailable = (ev) => { if (ev.data.size > 0) chunksRef.current.push(ev.data) }
      mr.onstop = () => {
        stream.getTracks().forEach((tr) => tr.stop())
        const blob = new Blob(chunksRef.current, { type: mr.mimeType || 'audio/webm' })
        if (blob.size > 0) void transcribeBlob(blob)
      }
      mr.start()
      setListening(true)
    } catch {
      setVoiceHint(t('Could not access the microphone. Check your browser permissions.'))
    }
  }

  const toggleVoiceMode = async () => {
    setVoiceHint(null)
    if (voiceMode) {
      stopSpeaking()
      setVoiceMode(false)
      return
    }
    let hasLocalTts = false
    try {
      const cfg = await api.get<{ tts_endpoint?: string; tts_engine?: string; selected_voice_id?: string }>('/node/v1/voice/config')
      hasLocalTts = Boolean((cfg.tts_endpoint ?? '').trim() || (cfg.tts_engine ?? '').trim() || (cfg.selected_voice_id ?? '').trim())
    } catch { /* check browser speech fallback */ }
    if (!hasLocalTts && !browserSpeechAvailable()) {
      setVoiceHint(t('No voice output is set up yet. Configure a voice on the Voice page.'))
      return
    }
    setVoiceMode(true)
  }

  const filteredConvs = useMemo(() => {
    const all = state?.conversations ?? []
    const q = search.trim().toLowerCase()
    if (!q) return all
    return all.filter((c) => c.title.toLowerCase().includes(q) || (c.search_text ?? '').includes(q))
  }, [state?.conversations, search])

  const primary = 'rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-50'
  const secondary = 'rounded-lg border border-line px-2 py-1 text-xs font-semibold text-text-1 hover:bg-bg-3 disabled:opacity-50'
  const iconBtn = 'inline-flex items-center gap-1 rounded-lg border border-line px-2 py-1 text-xs text-text-1 hover:bg-bg-3 disabled:opacity-50'

  const needsLeadSetup = !!state && !state.configured && mode === 'auto'
  const showLeadSetup = !!state && (!state.configured || changingLead)
  const turns = state?.turns ?? []
  const isEmpty = turns.length === 0
  const activeConv = (state?.conversations ?? []).find((c) => c.id === state?.active_id)
  const linkedWorkspaceId = !isPrivate ? (state?.workspace_id || activeConv?.workspace_id || '') : ''
  const linkedWorkspace = linkedWorkspaceId ? guilds[linkedWorkspaceId] : undefined

  const composer = (
    <form
      className={'sc-composer ' + (dragging ? 'sc-composer-drag' : '')}
      data-swarm-composer
      onSubmit={(e) => { e.preventDefault(); sendPrompt(draft, attachments) }}
      onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => { e.preventDefault(); setDragging(false); if (e.dataTransfer.files?.length) void addFiles(e.dataTransfer.files) }}
    >
      {attachments.length > 0 && (
        <div className="sc-att-row" data-swarm-attachments>
          {attachments.map((a, idx) => (
            <div key={a.name + idx} className="sc-att-chip" data-swarm-att-chip>
              {a.kind === 'image' && a.data_url && <img src={a.data_url} alt={a.name} className="sc-att-thumb" />}
              <span className="truncate text-xs text-text-0">{a.name}</span>
              <span className="text-[10px] text-text-2">{formatBytes(a.size)}</span>
              <button type="button" aria-label={t('Remove')} onClick={() => setAttachments((prev) => prev.filter((_, i) => i !== idx))} className="text-text-2 hover:text-text-0"><X size={12} /></button>
            </div>
          ))}
        </div>
      )}
      <textarea
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        rows={isEmpty ? 4 : 3}
        maxLength={10000}
        disabled={needsLeadSetup}
        aria-label={t('Message')}
        placeholder={needsLeadSetup ? t('Choose your lead model above to start in Auto mode, or pick a specific model below.') : isPrivate ? t('Write a private message… (not saved to history)') : t('Ask anything, or list tasks on separate lines…')}
        data-swarm-chat-input
        className="sc-textarea"
        onKeyDown={(e) => {
          if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
            e.preventDefault()
            sendPrompt(draft, attachments)
          }
        }}
      />
      <div className="sc-toolbar">
        <div className="sc-toolbar-left">
          <input
            ref={fileInputRef}
            type="file"
            multiple
            accept="image/*,.txt,.md,.json,.csv,.js,.ts,.tsx,.py,.go,.rs,.html,.css,.yml,.yaml,.xml,.log,.sh,.sql"
            className="sr-only"
            data-swarm-file-input
            onChange={(e) => { if (e.target.files?.length) void addFiles(e.target.files); e.target.value = '' }}
          />
          <button type="button" className={iconBtn} onClick={() => fileInputRef.current?.click()} disabled={busy || running} title={t('Attach file or image')} aria-label={t('Attach file or image')} data-swarm-attach>
            <Paperclip size={14} /><span>{t('Attach')}</span>
          </button>
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value)}
            aria-label={t('Model or mode')}
            title={t('Auto: your lead model routes tasks')}
            data-swarm-mode-picker
            className="sc-select"
          >
            <option value="auto">{t('Auto: your lead model routes tasks')}{state?.model ? ' (' + state.model + ')' : ''}</option>
            {models.map((m) => (
              <option key={m.id} value={m.id}>{m.model} — {t(m.machine)}</option>
            ))}
          </select>
          <select
            value={effort}
            onChange={(e) => setEffort(e.target.value as 'auto' | 'fast' | 'deep')}
            aria-label={t('Thinking effort')}
            title={t('Thinking effort')}
            data-swarm-effort-picker
            className="sc-select"
          >
            <option value="auto">{t('Thinking: Auto')}</option>
            <option value="fast">{t('Fast (no thinking)')}</option>
            <option value="deep">{t('Deep thinking')}</option>
          </select>
        </div>
        <div className="sc-toolbar-right">
          <button
            type="button"
            className={iconBtn + (listening ? ' border-accent text-accent' : '')}
            onClick={() => void toggleMic()}
            disabled={busy || running}
            aria-label={listening ? t('Stop dictation') : t('Voice input')}
            title={listening ? t('Stop dictation') : t('Voice input')}
            data-swarm-mic
          >
            {listening ? <MicOff size={14} /> : <Mic size={14} />}
          </button>
          {running ? (
            <button type="button" className={primary} onClick={stopRunning} data-swarm-stop>
              <span className="inline-flex items-center gap-1"><Square size={12} />{t('Stop')}</span>
            </button>
          ) : (
            <button type="submit" className={primary} disabled={busy || needsLeadSetup || (!draft.trim() && attachments.length === 0)} data-swarm-chat-send>
              {t('Send')}
            </button>
          )}
        </div>
      </div>
    </form>
  )

  return (
    <main className="sc-shell flex-1 min-w-0 bg-bg-2" data-swarm-chat>
      {historyOpen && (
        <aside className="sc-sidebar" aria-label={t('Chat history')} data-swarm-history>
          <div className="sc-sidebar-top">
            <button type="button" className={primary + ' w-full inline-flex items-center justify-center gap-1.5'} onClick={() => void newChat()} disabled={busy || running} data-swarm-new-chat>
              <Plus size={15} /><span>{t('New chat')}</span>
            </button>
            <div className="sc-search-wrap">
              <Search size={13} className="text-text-2 shrink-0" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('Search chats…')}
                aria-label={t('Search chats…')}
                data-swarm-history-search
                className="sc-search-input"
              />
            </div>
          </div>
          <div className="sc-conv-list">
            {filteredConvs.length === 0 && (
              <p className="px-2 py-3 text-xs text-text-2">{search.trim() ? t('No matching chats.') : t('No saved chats yet.')}</p>
            )}
            {filteredConvs.map((c) => {
              const active = !isPrivate && c.id === state?.active_id
              const ws = c.workspace_id ? guilds[c.workspace_id] : undefined
              return (
                <div key={c.id} className={'sc-conv-item ' + (active ? 'sc-conv-active' : '')} data-swarm-conv={c.id}>
                  {renamingId === c.id ? (
                    <form className="flex items-center gap-1 w-full" onSubmit={(e) => { e.preventDefault(); void saveRename(c.id) }}>
                      <input
                        autoFocus
                        maxLength={80}
                        value={renameText}
                        onChange={(e) => setRenameText(e.target.value)}
                        aria-label={t('Rename chat')}
                        data-swarm-rename-input
                        className="flex-1 min-w-0 bg-bg-0 border border-line rounded-md px-1.5 py-0.5 text-xs text-text-0"
                      />
                      <button type="submit" className={secondary} data-swarm-rename-save>{t('Save')}</button>
                      <button type="button" className={secondary} onClick={() => setRenamingId(null)}><X size={12} /></button>
                    </form>
                  ) : (
                    <>
                      <button type="button" className="sc-conv-btn" onClick={() => void openConv(c.id)} data-swarm-conv-open={c.id}>
                        <span className="truncate text-xs font-medium text-text-0">{c.title}</span>
                        {ws && <span className="truncate text-[10px] text-text-2">{ws.name}</span>}
                      </button>
                      <div className="sc-conv-actions">
                        <button type="button" aria-label={t('Rename chat')} title={t('Rename chat')} data-swarm-conv-rename={c.id} onClick={() => { setRenamingId(c.id); setRenameText(c.title) }} className="p-1 text-text-2 hover:text-text-0"><Pencil size={12} /></button>
                        <button type="button" aria-label={t('Delete chat')} title={t('Delete chat')} data-swarm-conv-delete={c.id} onClick={() => void deleteConv(c.id)} className="p-1 text-text-2 hover:text-danger"><Trash2 size={12} /></button>
                      </div>
                    </>
                  )}
                </div>
              )
            })}
          </div>
        </aside>
      )}

      <div className="sc-main">
        <header className="sc-header">
          <div className="flex items-center gap-2 min-w-0">
            <button type="button" className={iconBtn} onClick={() => setHistoryOpen((v) => !v)} aria-label={t('Chat history')} title={t('Chat history')} data-swarm-history-toggle>
              <PanelLeft size={14} />
            </button>
            <h1 className="text-base font-semibold truncate">{isPrivate ? t('Private chat') : (activeConv?.title || t(SWARM_CHAT_LABEL))}</h1>
            {isPrivate && <span className="sc-badge" data-swarm-private-badge>{t('Temporary · not saved')}</span>}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {!isPrivate && (
              <div className="inline-flex items-center gap-1">
                <FolderKanban size={13} className="text-text-2" />
                <select
                  value={linkedWorkspaceId}
                  onChange={(e) => void linkWorkspace(e.target.value)}
                  aria-label={t('Link to workspace')}
                  title={t('Link to workspace')}
                  data-swarm-workspace-picker
                  className="sc-select"
                >
                  <option value="">{t('No workspace')}</option>
                  {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
                </select>
                {linkedWorkspace && (
                  <Link to={'/channels/' + linkedWorkspace.id} className="text-xs text-accent hover:underline" data-swarm-workspace-link>{t('Open')}</Link>
                )}
              </div>
            )}
            <button
              type="button"
              className={iconBtn + (isPrivate ? ' border-accent text-text-0 bg-bg-3' : '')}
              onClick={() => void togglePrivate()}
              disabled={busy || running}
              aria-pressed={isPrivate}
              data-swarm-private-toggle
            >
              <EyeOff size={13} /><span>{t('Private')}</span>
            </button>
            <button
              type="button"
              className={iconBtn + (voiceMode ? ' border-accent text-text-0 bg-bg-3' : '')}
              onClick={() => void toggleVoiceMode()}
              aria-pressed={voiceMode}
              data-swarm-voice-mode
            >
              {voiceMode ? <Volume2 size={13} /> : <VolumeX size={13} />}<span>{t('Voice')}</span>
            </button>
            {state?.configured && (
              <button type="button" className={secondary} disabled={busy || running} data-swarm-change-model onClick={() => {
                setChangingLead(!changingLead)
                setChoice('')
                if (!changingLead) void load(true).catch((e: Error) => setError(e.message))
              }}>{t(LEAD_MODEL_LABEL)}{state.model ? ': ' + state.model : ''}</button>
            )}
          </div>
        </header>

        <div className="sc-body" aria-live="polite">
          <div className={'sc-inner ' + (isEmpty ? 'sc-inner-empty' : '')}>
            {error && <p role="alert" className="text-sm text-danger" data-swarm-error>{t(error)}</p>}
            {voiceHint && (
              <p role="status" className="text-xs text-text-2" data-swarm-voice-hint>
                {voiceHint} <Link to="/voice" className="text-accent font-semibold">{t('Voice')}</Link>
              </p>
            )}
            {!state && !error && <p className="text-sm text-text-2">{t('Connecting…')}</p>}

            {showLeadSetup && (
              <div className="sc-setup-card" data-swarm-chat-setup>
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <p className="text-sm font-semibold text-text-0">{t('Choose your lead model')}</p>
                    <p className="text-xs text-text-2">{t('Auto: your lead model routes tasks across your swarm.')}</p>
                  </div>
                  {state?.configured && (
                    <button type="button" className={secondary} onClick={() => setChangingLead(false)}>{t('Close')}</button>
                  )}
                </div>
                {models.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <select value={choice} onChange={(e) => setChoice(e.target.value)} aria-label={t('Choose your lead model')} data-swarm-model-picker
                      className="flex-1 min-w-0 bg-bg-0 border border-line rounded-lg px-2 py-1.5 text-sm text-text-0">
                      <option value="">{t('Choose a model')}</option>
                      {models.map((m) => <option key={m.id} value={m.id}>{m.model} — {t(m.machine)}</option>)}
                    </select>
                    <button type="button" className={primary} disabled={!choice || busy} onClick={() => void saveLeadModel()} data-swarm-model-save>{t('Save')}</button>
                    <button type="button" className={secondary} disabled={busy} onClick={() => void act(() => load(true))}>{t('Refresh')}</button>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs text-text-1">{t('No models are running now.')} <Link to="/models" className="text-success font-semibold">{t('Model Library')}</Link></p>
                    <button type="button" className={secondary} disabled={busy} onClick={() => void act(() => load(true))}>{t('Refresh')}</button>
                  </div>
                )}
              </div>
            )}

            {isEmpty ? (
              <div className="sc-empty-hero" data-swarm-empty>
                <h2 className="text-2xl font-bold text-text-0 text-center">{isPrivate ? t('Private chat') : t('How can your swarm help?')}</h2>
                <p className="text-xs text-text-2 text-center">
                  {isPrivate ? t('Messages in a private chat stay in memory only and are not saved to history.') : t('Send a message, attach files or images, or list several tasks on separate lines.')}
                </p>
                {composer}
              </div>
            ) : (
              <div className="space-y-4">
                {turns.map((x) => (
                  <div key={x.id} className="space-y-2" data-swarm-turn={x.id} data-status={x.status}>
                    <div className="sc-user-bubble">
                      {editingTurnId === x.id ? (
                        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); sendPrompt(editText, x.attachments ?? [], x.id) }}>
                          <textarea
                            value={editText}
                            onChange={(e) => setEditText(e.target.value)}
                            rows={3}
                            className="w-full bg-bg-0 border border-line rounded-lg px-2 py-1 text-sm text-text-0"
                            data-swarm-edit-input
                          />
                          <div className="flex justify-end gap-2">
                            <button type="button" className={secondary} onClick={() => setEditingTurnId(null)}>{t('Cancel')}</button>
                            <button type="submit" className={primary} disabled={busy || running || !editText.trim()} data-swarm-edit-save>{t('Save & send')}</button>
                          </div>
                        </form>
                      ) : (
                        <>
                          {x.attachments && x.attachments.length > 0 && (
                            <div className="sc-att-row mb-2">
                              {x.attachments.map((a, idx) => (
                                <div key={a.name + idx} className="sc-att-chip">
                                  {a.kind === 'image' && a.data_url && <img src={a.data_url} alt={a.name} className="sc-att-thumb" />}
                                  <span className="truncate text-xs">{a.name}</span>
                                </div>
                              ))}
                            </div>
                          )}
                          <div className="text-sm whitespace-pre-wrap break-words">{x.prompt}</div>
                          <div className="sc-turn-actions">
                            <button type="button" className={iconBtn} onClick={() => copyText('u-' + x.id, x.prompt)} data-swarm-copy-user>
                              {copiedId === 'u-' + x.id ? <Check size={12} /> : <Copy size={12} />}<span>{copiedId === 'u-' + x.id ? t('Copied') : t('Copy')}</span>
                            </button>
                            <button type="button" className={iconBtn} disabled={busy || running} onClick={() => { setEditingTurnId(x.id); setEditText(x.prompt) }} data-swarm-edit-turn={x.id}>
                              <Pencil size={12} /><span>{t('Edit')}</span>
                            </button>
                          </div>
                        </>
                      )}
                    </div>

                    <div className="sc-ai-bubble">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-semibold text-text-1">{t(SWARM_CHAT_LABEL)}</span>
                        {x.effort && x.effort !== 'auto' && <span className="sc-badge">{x.effort === 'deep' ? t('Deep thinking') : t('Fast')}</span>}
                        {x.job_id && <span className="sc-badge" data-swarm-routed>{t('Routed through the task splitter')}</span>}
                      </div>
                      {x.capability && <div className="text-xs text-text-2" data-swarm-capability>{t(x.capability)}</div>}
                      {(x.models?.length ?? 0) > 0 && <div className="text-xs text-text-2" data-swarm-models>{t('Models')}: {x.models!.join(', ')}</div>}
                      {x.thinking && (
                        <details className="sc-thinking" data-swarm-thinking>
                          <summary className="inline-flex items-center gap-1 text-xs font-medium text-text-2 cursor-pointer"><Brain size={12} />{t('Thought process')}</summary>
                          <div className="mt-1 text-xs text-text-2 whitespace-pre-wrap break-words">{x.thinking}</div>
                        </details>
                      )}
                      {x.status === 'working' && (
                        <div className="flex items-center gap-2 text-sm text-text-1">
                          <span>{x.phase === 'checking' ? t('Checking capabilities…') : t('Working…')}</span>
                          <button type="button" className={secondary} onClick={() => void api.post(base + '/cancel', { id: x.id }).catch((e: Error) => setError(e.message))}>{t('Stop')}</button>
                        </div>
                      )}
                      {x.status === 'failed' && <p role="alert" className="text-sm text-danger whitespace-pre-wrap break-words">{x.error}</p>}
                      {x.status === 'canceled' && <p className="text-sm text-text-2">{t('Canceled')}</p>}
                      {x.answer && <div className="text-sm whitespace-pre-wrap break-words" data-swarm-answer>{x.answer}</div>}
                      {x.status !== 'working' && (
                        <div className="sc-turn-actions">
                          {x.answer && (
                            <button type="button" className={iconBtn} onClick={() => copyText('a-' + x.id, x.answer || '')} data-swarm-copy={x.id}>
                              {copiedId === 'a-' + x.id ? <Check size={12} /> : <Copy size={12} />}<span>{copiedId === 'a-' + x.id ? t('Copied') : t('Copy')}</span>
                            </button>
                          )}
                          <button type="button" className={iconBtn} disabled={busy || running} onClick={() => sendPrompt(x.prompt, x.attachments ?? [], x.id)} data-swarm-regenerate={x.id}>
                            <RefreshCw size={12} /><span>{t('Regenerate')}</span>
                          </button>
                          {x.answer && (
                            <button type="button" className={iconBtn} onClick={() => void speakAloud(x.answer || '')} data-swarm-speak={x.id}>
                              <Volume2 size={12} /><span>{t('Read aloud')}</span>
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
                <div ref={endRef} />
              </div>
            )}
          </div>
        </div>

        {!isEmpty && (
          <div className="sc-dock">
            <div className="sc-dock-inner">{composer}</div>
          </div>
        )}
      </div>
    </main>
  )
}
