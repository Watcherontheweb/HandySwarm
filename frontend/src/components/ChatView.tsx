import { micConstraints } from './VoiceSetupExtras'
import { TrustWindowBadge } from './TrustWindowBadge'
import { Paperclip, Bot, Hash, History, Mic, MicOff, Plus, Search, SendHorizontal, SlidersHorizontal, Users, X } from '../lib/icons'
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useNavigate } from '../lib/router'
import { dmPartner, useStore, useWorld } from '../store'
import { fetchFrontmanConfig, type FrontmanConfigResponse } from '../lib/nodeFrontmanApi'
import type { Channel, Message } from '../lib/types'
import { effectivePerms } from '../lib/guardrails'
import { P, has } from '../lib/perms'
import Avatar, { AgentBadge } from './Avatar'
import { AgentSandboxBadge, matchDockInstance, useDockInstances, isUnsandboxedRunning } from './SandboxBadge'
import MessageItem from './MessageItem'
import SearchPanel from './SearchPanel'
import { uploadAttachment } from '../lib/upload'
import { formatBytes } from './AttachmentList'
import type { Attachment } from '../lib/types'
import MemberList from './MemberList'
import BotSettingsModal from './BotSettingsModal'
import { api, BACKEND } from '../lib/api'
import WebBotSuggestions from './WebBotSuggestions'
import { useBotRuntime } from '../lib/botRuntime'
import { passkeyProofHeaders } from '../lib/session'
import { t, useT } from '../lib/i18n'
import { recordingToWav16k } from '../lib/wavEncode'
import { localizedPreview, localizedReply, localizedThreadTitle } from '../lib/systemReplies'
import { formatTime } from '../lib/format'
import { NoVoiceNotice, ReadAloudToggle, useAutoSpeak, useReadAloud } from './SpeakBack'
import ToolApprovalCard, { onSigningHost, type Members, type ToolProposal } from './ToolApprovalCard'
import { browserProposalsEnv, denyProposalOnNode, dropProposal, fetchProposalList, onTurnEvent, proposalsChangedBy, proposalsErrorText, type ProposalsEnv } from '../lib/toolProposals'

const EMPTY: Message[] = []
const GROUP_MS = 7 * 60_000

interface BotThreadSummary {
  channel_id: string
  title: string
  message_count: number
  last_message_at: string
  preview: string
}

interface BotHistoryMatch {
  channel_id: string
  message_id: string
  author_id: string
  author_name: string
  content: string
  created_at: string
}

interface BotHistoryResponse {
  bot_id: string
  query?: string
  threads: BotThreadSummary[]
  matches: BotHistoryMatch[]
}

/** The ids of tool calls still waiting for approval, joined; empty when none wait. */
export function waitingToolCallsKey(messages: readonly { tool_calls?: readonly { id: string; status: string }[] }[]): string {
  const ids: string[] = []
  for (const m of messages) for (const c of m.tool_calls ?? []) if (c.status === 'waiting') ids.push(c.id)
  return ids.join(',')
}

/** The open tool proposals the chat shows as approval cards (G5-27). */
/** signingHost is the signing hostname the node sent with the list (D130); empty until a list arrives, and then no card shows. */
export type ProposalsState =
  | { status: 'idle'; proposals: ToolProposal[]; error: null; signingHost: string }
  | { status: 'ready'; proposals: ToolProposal[]; error: null; signingHost: string }
  | { status: 'error'; proposals: ToolProposal[]; error: string; signingHost: string }

export const initialProposals: ProposalsState = { status: 'idle', proposals: [], error: null, signingHost: '' }

export type ProposalsAction = { type: 'answered'; proposalId: string } | { type: 'loaded'; state: ProposalsState }

/** An answered card leaves the list at once; a fresh read replaces the list. */
export function proposalsReduce(s: ProposalsState, a: ProposalsAction): ProposalsState {
  if (a.type === 'answered') return { ...s, proposals: dropProposal(s.proposals, a.proposalId) }
  return a.state
}

/** Reads the open proposals once. A failure is one fixed sentence, never the relay's code, and is not retried. */
export async function loadProposals(env: ProposalsEnv): Promise<ProposalsState> {
  try {
    const got = await fetchProposalList(env)
    return { status: 'ready', proposals: got.proposals, error: null, signingHost: got.signingHost }
  } catch (e) {
    return { status: 'error', proposals: [], error: proposalsErrorText(e), signingHost: '' }
  }
}

/**
 * One approval card per open proposal, only when the page is on the signing hostname; a failed read shows its sentence.
 * The card checks the hostname itself; this list checks it too so a list on another host shows nothing at all.
 */
export function ToolProposalCards({ state, members, currentHost, viewerIsMinor, onDenied, onClosed, t }: {
  state: ProposalsState; members: Members; currentHost?: string; viewerIsMinor?: boolean
  onDenied: (proposalId: string) => void; onClosed: (proposalId: string) => void
  t: (s: string, vars?: Record<string, string | number>) => string
}) {
  const host = currentHost ?? (typeof location === 'undefined' ? '' : location.hostname)
  // D130: the signing host is the one the node sent, never this page's own location.
  const signingHost = state.signingHost
  const onHost = onSigningHost(host, signingHost)
  const shown = onHost ? state.proposals : []
  // A failed read carries no signing host; its fixed sentence names no proposal, so it shows on any host.
  const failed = (onHost || signingHost === '') && state.status === 'error' && state.error
  if (shown.length === 0 && !failed) return null
  return (
    <div className="px-4 pb-2 flex flex-col gap-2" data-tool-proposals>
      {failed && <p role="status" className="text-xs text-text-2" data-tool-proposals-error>{t(state.error ?? '')}</p>}
      {shown.map((p) => (
        <ToolApprovalCard key={p.proposal_id} proposal={p} members={members} signingHost={signingHost} currentHost={host} viewerIsMinor={viewerIsMinor}
          onClosed={() => onClosed(p.proposal_id)} onDenied={onDenied} />
      ))}
    </div>
  )
}


function modelModeLabel(model?: string): string {
  const m = (model ?? '').trim()
  if (!m || m === 'auto' || m === 'local-default' || m === 'party-line') return t('Party line (auto)')
  return `${t('Pinned')}: ${m}`
}

function agentLabel(agent?: string): string {
  switch (agent) {
    case 'hermes': return 'Hermes'
    case 'opencode': return 'OpenCode'
    case 'openclaw': return 'OpenClaw'
    default: return t('the local model')
  }
}

/**
 * Clean single-composer chat view for Bot DMs and shared workspace rooms.
 * Bot DMs include a "New Chat" button for fresh context windows and a browsable/searchable History drawer.
 */
export default function ChatView({ channelId }: { channelId: string }) {
  const t = useT()
  const navigate = useNavigate()
  const channel = useStore((s) => s.channels[channelId])
  const messages = useStore((s) => s.messages[channelId] ?? EMPTY)
  const users = useStore((s) => s.users)
  const meId = useStore((s) => s.meId)
  const typing = useStore((s) => s.typing[channelId])
  const loadMessages = useStore((s) => s.loadMessages)
  const send = useStore((s) => s.send)
  const pushToast = useStore((s) => s.pushToast)
  const membersOpen = useStore((s) => s.membersOpen)
  const setMembersOpen = useStore((s) => s.setMembersOpen)
  const w = useWorld(channel?.guild_id)
  const scroller = useRef<HTMLDivElement>(null)
  const mediaRecRef = useRef<MediaRecorder | null>(null)
  const micStreamRef = useRef<MediaStream | null>(null)
  const [draft, setDraft] = useState('')
  const [sendRaw, setSendRaw] = useState(false)
  // Kids' Companion: a parent who clicked "Design a custom plan with your agent" arrives with a prefilled prompt.
  useEffect(() => {
    try {
      const raw = sessionStorage.getItem('handyswarm.companionPlanDraft')
      if (!raw) return
      const d = JSON.parse(raw) as { channel: string; text: string }
      if (d.channel === channelId && d.text) {
        setDraft(d.text)
        sessionStorage.removeItem('handyswarm.companionPlanDraft')
      }
    } catch { /* ignore */ }
  }, [channelId])
  const [, tick] = useState(0)
  const [proposals, setProposals] = useState<ProposalsState>(initialProposals)
  const [frontmanCfg, setFrontmanCfg] = useState<FrontmanConfigResponse | null>(null)
  const [listening, setListening] = useState(false)
  const [micHint, setMicHint] = useState<string | null>(null)
  const [startingFresh, setStartingFresh] = useState(false)
  const [historyOpen, setHistoryOpen] = useState(false)
  const [botSettingsOpen, setBotSettingsOpen] = useState(false)
  const [historyQuery, setHistoryQuery] = useState('')
  const [historyData, setHistoryData] = useState<BotHistoryResponse | null>(null)
  const [historyLoading, setHistoryLoading] = useState(false)
  const [readAloud, setReadAloud] = useReadAloud()
  const [searchOpen, setSearchOpen] = useState(false)
  const [pending, setPending] = useState<Attachment[]>([])
  const [uploading, setUploading] = useState(false)
  const fileRef = useRef<HTMLInputElement | null>(null)
  const loaded = useStore((s) => s.messages[channelId] !== undefined)
  useAutoSpeak(channelId, messages, loaded, readAloud)

  const reloadProposals = useCallback(() => { void loadProposals(browserProposalsEnv()).then((got) => setProposals(got)) }, [])
  const answeredProposal = useCallback((proposalId: string) => {
    setProposals((cur) => proposalsReduce(cur, { type: 'answered', proposalId }))
    reloadProposals()
  }, [reloadProposals])
  const denyProposalHere = useCallback((proposalId: string) => {
    answeredProposal(proposalId)
    void denyProposalOnNode(browserProposalsEnv(), proposalId).catch(() => {}).then(() => reloadProposals())
  }, [answeredProposal, reloadProposals])

  useEffect(() => { reloadProposals() }, [channelId, reloadProposals])
  useEffect(() => onTurnEvent((ev) => { if (proposalsChangedBy(ev)) reloadProposals() }), [reloadProposals])
  // A chat-tools job that starts waiting for approval shows up in the message list, not the turn stream: read the
  // proposals again whenever the set of waiting tool calls changes, so its card appears without a reload.
  const waitingKey = waitingToolCallsKey(messages)
  useEffect(() => { reloadProposals() }, [waitingKey, reloadProposals])

  useEffect(() => { void loadMessages(channelId) }, [channelId, loadMessages])
  useLayoutEffect(() => { const el = scroller.current; if (el) el.scrollTop = el.scrollHeight }, [messages, channelId])
  useEffect(() => { const i = setInterval(() => tick((n) => n + 1), 2000); return () => clearInterval(i) }, [])
  useEffect(() => () => { try { mediaRecRef.current?.stop() } catch { /* already stopped */ } micStreamRef.current?.getTracks().forEach((tr) => tr.stop()) }, [])

  const isDm = channel?.kind === 'dm'
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  useEffect(() => { if (chatOnly) return; let alive = true; void fetchFrontmanConfig().then((c) => { if (alive) setFrontmanCfg(c) }).catch(() => {}); return () => { alive = false } }, [chatOnly])
  const allGuilds = useStore((s) => s.guilds)
  const allRoles = useStore((s) => s.roles)
  const allMembers = useStore((s) => s.members)
  const partner = isDm && channel ? users[dmPartner(channel, meId) ?? ''] : undefined
  const isBotDm = !!isDm && partner?.account_type === 'agent'
  // The engines list describes configuration, not whether a model is loaded.
  // The shared bot runtime reads the swarm overview, the same source the bot lists use,
  // and refreshes while the chat is open, so stopping the model updates this line.
  const partnerRuntime = useBotRuntime(partner ?? { account_type: 'human' }, isBotDm && BACKEND === 'go')
  const localModelRunning: boolean | null = !partnerRuntime || partnerRuntime.badgeKey === 'unknown' ? null : partnerRuntime.hasRunningModel
  const dockInstancesForBadge = useDockInstances()
  const dockPartner = isBotDm && partner ? matchDockInstance(dockInstancesForBadge, partner.id, partner.display_name) : undefined
  const dockPartnerUnsandboxed = !!dockPartner && isUnsandboxedRunning(dockPartner)

  const loadHistory = useCallback(async (botId: string, q: string) => {
    setHistoryLoading(true)
    try {
      const qs = q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ''
      const res = await api.get<BotHistoryResponse>(`/bots/${botId}/history${qs}`)
      setHistoryData(res)
    } catch {
      setHistoryData({ bot_id: botId, query: q, threads: [], matches: [] })
    } finally {
      setHistoryLoading(false)
    }
  }, [])

  useEffect(() => {
    if (historyOpen && isBotDm && partner) {
      void loadHistory(partner.id, historyQuery)
    }
  }, [historyOpen, isBotDm, partner, historyQuery, loadHistory])

  const startFreshChat = async () => {
    if (!partner || startingFresh) return
    setStartingFresh(true)
    try {
      const ch = await api.post<Channel>('/users/@me/channels', { recipient_id: partner.id, new_chat: true })
      setHistoryOpen(false)
      navigate(`/channels/@me/${ch.id}`)
    } catch (e) {
      pushToast((e as Error).message || t('Could not start a new chat'), 'error')
    } finally {
      setStartingFresh(false)
    }
  }

  // Microphone: record locally in the browser, then ask this household's node to turn the
  // recording into text with its local speech-to-text server. The browser's built-in
  // SpeechRecognition is not used: it sends audio to a cloud service and can hang forever here.
  const stopTracks = () => { micStreamRef.current?.getTracks().forEach((t) => t.stop()); micStreamRef.current = null }

  const transcribeRecording = async (blob: Blob) => {
    if (blob.size < 200) {
      setMicHint(t('Nothing was recorded. Click the microphone, speak, then click it again to stop.'))
      return
    }
    setMicHint(t('Turning your recording into text…'))
    const path = '/node/v1/voice/transcribe'
    try {
      let upload: Blob = blob
      let type = (blob.type || 'audio/webm').split(';')[0].trim() || 'audio/webm'
      try {
        const cfg = await api.get<{ stt_engine?: string }>('/node/v1/voice/config')
        if (cfg.stt_engine === 'tinyasr' && type !== 'audio/wav') {
          upload = await recordingToWav16k(blob)
          type = 'audio/wav'
        }
      } catch {
        // Keep the original recording; the node reports the problem.
      }
      const headers: Record<string, string> = { 'X-Skein-Request': '1', 'Content-Type': type, ...(await passkeyProofHeaders('POST', path)) }
      const res = await fetch('/api' + path, { method: 'POST', headers, credentials: 'same-origin', body: upload })
      const raw = await res.text()
      let data: { text?: string; error?: string; code?: string } = {}
      try { data = raw ? JSON.parse(raw) : {} } catch { data = {} }
      if (!res.ok) {
        const code = data.code ?? data.error ?? ''
        if (code === 'tinyasr_not_installed') setMicHint(t('TinyASR is selected, but its model is not downloaded yet. An admin can download it on the Voice page. Please type your message.'))
        else if (res.status === 503 || code === 'stt_not_configured') setMicHint(t('Your voice was recorded, but this household has no local speech-to-text server set up, so it cannot be turned into text. An admin can set one in the voice settings on the Swarm page. Please type your message.'))
        else if (res.status === 502 || code === 'upstream_error') setMicHint(t('Your voice was recorded, but the local speech-to-text server did not answer. Please type your message, or ask an admin to check the Voice settings.'))
        else if (res.status === 403) setMicHint(t('Your account is not allowed to use speech-to-text here. Please type your message.'))
        else if (res.status === 415) setMicHint(t('The recording format was not accepted by speech-to-text. Please type your message.'))
        else if (res.status === 401) setMicHint(t('Your sign-in has expired. Sign in again to use the microphone.'))
        else setMicHint(t('Speech-to-text failed ({reason}). Please type your message.', { reason: code || String(res.status) }))
        return
      }
      const spoken = (data.text ?? '').trim()
      if (!spoken) { setMicHint(t('Speech-to-text finished but did not hear any words. Try again, speaking closer to the microphone.')); return }
      setDraft((prev) => (prev.trim() ? prev.trim() + ' ' + spoken : spoken))
      setMicHint(null)
    } catch (e) {
      setMicHint(t('Could not reach this household’s server to turn the recording into text ({reason}). Please type your message.', { reason: (e as Error).message || 'network error' }))
    }
  }

  const finishRecording = () => {
    const mr = mediaRecRef.current
    if (mr && mr.state !== 'inactive') mr.stop()
    setListening(false)
  }

  const toggleMic = async () => {
    setMicHint(null)
    if (listening) { finishRecording(); return }
    // Stop early, with the reason, when no local speech-to-text is configured.
    try {
      const cfg = await api.get<{ stt_endpoint?: string; stt_engine?: string }>('/node/v1/voice/config')
      if (cfg.stt_engine !== 'tinyasr' && !(cfg.stt_endpoint ?? '').trim()) {
        setMicHint(t('Voice typing is not set up: this household has no local speech-to-text server. An admin can set one in the voice settings on the Swarm page. Please type your message.'))
        return
      }
    } catch (e) {
      setMicHint(t('Could not check the voice settings ({reason}). Please type your message.', { reason: (e as Error).message || 'unknown error' }))
      return
    }
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      setMicHint(t('This browser cannot record from a microphone. Please type your message.'))
      return
    }
    setMicHint(t('Waiting for the microphone…'))
    let stream: MediaStream
    try {
      const ask = navigator.mediaDevices.getUserMedia({ audio: micConstraints() })
      ask.then((late) => { if (micTimedOut) late.getTracks().forEach((tr) => tr.stop()) }).catch(() => {})
      let micTimedOut = false
      stream = await Promise.race([
        ask,
        new Promise<MediaStream>((_, reject) => {
          const sig = AbortSignal.timeout(10000)
          sig.addEventListener('abort', () => { micTimedOut = true; reject(Object.assign(new Error('timeout'), { name: 'TimeoutError' })) })
        }),
      ])
    } catch (e) {
      const name = (e as Error).name
      if (name === 'TimeoutError') setMicHint(t('The microphone did not respond within 10 seconds. It may be waiting for a permission prompt, or another program may be holding it.'))
      else if (name === 'NotAllowedError' || name === 'SecurityError') setMicHint(t('Microphone access was blocked. Allow the microphone for this site in the browser, then try again.'))
      else if (name === 'NotFoundError' || name === 'OverconstrainedError') setMicHint(t('No microphone was found on this computer.'))
      else if (name === 'NotReadableError') setMicHint(t('The microphone could not be opened. Another program may be using it, or the sound system refused access.'))
      else setMicHint(t('The microphone could not be opened ({reason}).', { reason: name || (e as Error).message || 'unknown error' }))
      return
    }
    try {
      micStreamRef.current = stream
      const preferred = ['audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus', 'audio/mp4'].find((m) => MediaRecorder.isTypeSupported?.(m))
      const mr = preferred ? new MediaRecorder(stream, { mimeType: preferred }) : new MediaRecorder(stream)
      const chunks: Blob[] = []
      mr.ondataavailable = (ev) => { if (ev.data && ev.data.size > 0) chunks.push(ev.data) }
      mr.onerror = () => { stopTracks(); setListening(false); setMicHint(t('Recording stopped because of a microphone error.')) }
      mr.onstop = () => {
        stopTracks()
        mediaRecRef.current = null
        const blob = new Blob(chunks, { type: mr.mimeType || preferred || 'audio/webm' })
        void transcribeRecording(blob)
      }
      mediaRecRef.current = mr
      mr.start()
      setListening(true)
      setMicHint(t('Recording. Click the microphone again when you finish speaking.'))
    } catch (e) {
      stream.getTracks().forEach((tr) => tr.stop())
      micStreamRef.current = null
      setListening(false)
      setMicHint(t('Recording could not start ({reason}).', { reason: (e as Error).name || 'unknown error' }))
    }
  }

  if (!channel) return <div className="flex-1 flex items-center justify-center text-text-2">{t('Room not found')}</div>
  const agents = (channel.agent_ids ?? []).map((a) => users[a]).filter(Boolean)
  const hasChanPerm = (bit: number): boolean => {
    if (!meId) return true
    if (w) return has(effectivePerms(w, meId).effective, bit)
    if (!isDm || !chatOnly) return true
    const partnerId = partner?.id
    const allMine = Object.keys(allGuilds).filter((gid) => allMembers[gid]?.[meId])
    const shared = partnerId ? allMine.filter((gid) => allMembers[gid]?.[partnerId]) : []
    const checkIds = shared.length > 0 ? shared : allMine
    for (const gid of checkIds) {
      const g = allGuilds[gid]
      if (!g) continue
      const eff = effectivePerms({ guild: g, roles: allRoles[gid] ?? {}, members: allMembers[gid] ?? {}, users }, meId).effective
      if (!has(eff, bit)) return false
    }
    return true
  }
  const canSend = hasChanPerm(P.SEND_MESSAGES)
  const canReadHistory = hasChanPerm(P.READ_HISTORY)
  const typers = Object.entries(typing ?? {}).filter(([, exp]) => exp > Date.now()).map(([u]) => users[u]?.display_name).filter(Boolean)
  const title = isDm ? partner?.display_name ?? '' : channel.name
  // Kid accounts may upload only when an administrator allowed it (server: kid_attachments).
  const meIsMinor = !!(meId && users[meId]?.is_minor)
  const [kidUploadsAllowed, setKidUploadsAllowed] = useState(false)
  useEffect(() => {
    if (BACKEND !== 'go' || !meId || !meIsMinor) return
    let alive = true
    const load = () => { void api.get<{ kid_attachments?: boolean }>('/users/@me/prefs').then((p) => { if (alive) setKidUploadsAllowed(p.kid_attachments === true) }).catch(() => undefined) }
    load()
    window.addEventListener('focus', load)
    return () => { alive = false; window.removeEventListener('focus', load) }
  }, [meId, meIsMinor, channelId])
  const canAttach = hasChanPerm(P.ATTACH_FILES) && canSend && (!meIsMinor || BACKEND !== 'go' || kidUploadsAllowed)
  const submit = () => {
    const c = draft.trim()
    if (!c && pending.length === 0) return
    setDraft('')
    const ids = pending.map((a) => a.id)
    setPending([])
    const raw = sendRaw
    setSendRaw(false)
    void send(channelId, c, ids, raw)
  }
  const addFiles = async (files: FileList | File[]) => {
    if (!canAttach) { pushToast(t('You need Attach Files to upload files here'), 'error'); return }
    setUploading(true)
    for (const f of Array.from(files)) {
      try { const a = await uploadAttachment(channelId, f); setPending((p) => [...p, a]) } catch (e) { pushToast((e as Error).message, 'error') }
    }
    setUploading(false)
  }

  return (
    <div className="relative flex flex-1 min-w-0" data-chat-layout>
      <section className="flex flex-1 min-w-0 flex-col bg-bg-2" aria-label={title}>
        <header className="h-12 shrink-0 px-4 flex items-center gap-2 border-b border-line bg-bg-1 shadow-sm">
          {isDm ? (partner && <Avatar user={partner} size={24} presence />) : agents.length >= 2 ? <Bot size={20} className="text-agent" /> : <Hash size={20} className="text-text-2" />}
          <h1 className="font-bold truncate">{title}</h1>
          {isBotDm && partner && (
            <>
              <AgentBadge />
              <AgentSandboxBadge agentId={partner.id} name={partner.display_name} small />
              <span className="hidden sm:inline text-xs text-text-2 truncate">
                {modelModeLabel(partner.agent?.model)}
              </span>
              <span className="hidden sm:inline text-xs text-text-2 truncate" data-bot-agent-label>
                {'· ' + (!partner.agent?.agent_software && localModelRunning === false ? t('No model loaded') : t('answers with {agent}', { agent: agentLabel(partner.agent?.agent_software) })) + (partner.agent?.own_line ? ' · ' + t('own line') : '')}
              </span>
            </>
          )}
          {!isDm && channel.topic && <><span className="h-5 w-px bg-line mx-1" /><span className="text-sm text-text-2 truncate">{t(channel.topic)}</span></>}
          <div className="ml-auto flex items-center gap-2">
            <TrustWindowBadge compact />
            <ReadAloudToggle on={readAloud} set={setReadAloud} />
            <button type="button" onClick={() => setSearchOpen((v) => !v)} aria-pressed={searchOpen} className={`rounded p-1 ${searchOpen ? 'text-text-0' : 'text-text-2'} hover:text-text-0`} title={t('Search')} aria-label={t('Search')} data-search-btn><Search size={20} /></button>
            {isBotDm && partner && (
              <>
                <button
                  type="button"
                  onClick={() => void startFreshChat()}
                  disabled={startingFresh}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-3 px-2.5 py-1 text-xs font-medium text-text-0 hover:bg-bg-4 transition disabled:opacity-50"
                  title={t('Start a fresh context window with {name}', { name: partner.display_name })}
                  data-new-fresh-chat
                >
                  <Plus size={14} />
                  <span>{t('New Chat')}</span>
                </button>
                {!chatOnly && <button
                  type="button"
                  onClick={() => setBotSettingsOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-3 px-2.5 py-1 text-xs font-medium text-text-1 hover:bg-bg-4 hover:text-text-0 transition"
                  title={t('Bot Settings & Personality')}
                  data-bot-settings-btn
                >
                  <SlidersHorizontal size={14} />
                  <span>{t('Settings')}</span>
                </button>}
                <button
                  type="button"
                  onClick={() => setHistoryOpen((v) => !v)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${historyOpen ? 'border-text-0 bg-bg-4 text-text-0' : 'border-line bg-bg-3 text-text-1 hover:bg-bg-4 hover:text-text-0'}`}
                  aria-pressed={historyOpen}
                  title={t('Browse and search past chats with {name}', { name: partner.display_name })}
                  data-bot-history-btn
                >
                  <History size={14} />
                  <span>{t('History')}</span>
                </button>
              </>
            )}
            {!isBotDm && !chatOnly && frontmanCfg && (
              <span className="hidden md:inline-flex items-center gap-1 rounded-full border border-line bg-bg-3 px-2 py-0.5 text-xs text-text-1" data-chat-frontman-badge>
                <span className="font-semibold text-text-0">{t('Swarm routing')}</span>
                {frontmanCfg.specialists.filter((s) => s.enabled && (s.model?.trim() || s.engine_id?.trim())).length > 0 && (
                  <span className="text-text-2">· {frontmanCfg.specialists.filter((s) => s.enabled && (s.model?.trim() || s.engine_id?.trim())).length} {t('specialists')}</span>
                )}
              </span>
            )}
            {!isDm && agents.length >= 2 && <span className="hidden xl:flex items-center gap-1 rounded-full bg-agent/10 px-2 py-0.5 text-xs font-semibold text-agent" data-topic-room-agents={agents.length}><Bot size={13} />{t('{n} bots in this room', { n: agents.length })}</span>}
            {!isDm && <button onClick={() => setMembersOpen(!membersOpen)} className={`rounded p-1 ${membersOpen ? 'text-text-0' : 'text-text-2'} hover:text-text-0`} title={t('Member list')} aria-pressed={membersOpen}><Users size={20} /></button>}
          </div>
        </header>
        {isBotDm && partner && dockPartnerUnsandboxed && <div className="h-1 bg-warn" data-chat-unsandboxed-line title={t('Unsandboxed')} />}
        <div ref={scroller} className="flex-1 overflow-y-auto pb-4" data-message-list>
          <div className="px-4 pt-8 pb-2">
            <div className={`h-16 w-16 flex items-center justify-center ${isDm ? '' : 'rounded-full bg-bg-4'}`}>{isDm && partner ? <Avatar user={partner} size={64} /> : <Hash size={36} />}</div>
            <h2 className="mt-3 text-2xl font-bold">{isDm ? title : t('Welcome to #{name}', { name: channel.name })}</h2>
            <p className="text-sm text-text-2">
              {isDm
                ? t('This is your bot chat with {name}. Start a fresh context window anytime with New Chat.', { name: title })
                : channel.topic ? t(channel.topic) : null}
            </p>
          </div>
          {!canReadHistory && (
            <div className="mx-4 my-3 rounded-lg border border-line bg-bg-1 px-4 py-2.5 text-xs text-text-2" data-read-history-hidden>
              {t('Earlier message history is hidden by your role permissions. New messages sent while you are here will still appear.')}
            </div>
          )}
          {messages.map((m, i) => {
            const prev = messages[i - 1]
            const grouped = !!prev && prev.author_id === m.author_id && !m.kind && !prev.kind && new Date(m.created_at).getTime() - new Date(prev.created_at).getTime() < GROUP_MS
            return <MessageItem key={m.id} m={m} grouped={grouped} guildId={channel.guild_id} />
          })}
        </div>
        {BACKEND === 'go' && (
          <ToolProposalCards viewerIsMinor={meIsMinor} state={proposals} members={users} currentHost={typeof location === 'undefined' ? '' : location.hostname}
            onDenied={denyProposalHere} onClosed={answeredProposal} t={t} />
        )}
        <div className="px-4 pb-5 shrink-0">
          <NoVoiceNotice />
          <div className="h-5 text-xs text-text-2 flex items-center gap-1.5" data-typing>
            {typers.length > 0 && <><span className="flex gap-0.5"><span className="typing-dot" /><span className="typing-dot" /><span className="typing-dot" /></span><b className="text-text-1">{typers.join(', ')}</b> {typers.length > 1 ? t('are typing…') : t('is typing…')}</>}
          </div>
          {micHint && (
            <div className="mb-2 flex items-center justify-between gap-2 rounded-lg border border-line bg-bg-3 px-3 py-1.5 text-xs text-text-1" role="status" data-mic-hint>
              <span>{micHint}</span>
              <button type="button" onClick={() => setMicHint(null)} className="text-text-2 hover:text-text-0" aria-label={t('Dismiss')}>
                <X size={14} />
              </button>
            </div>
          )}
          {(pending.length > 0 || uploading) && (
            <div className="mb-2 flex flex-wrap gap-2" data-pending-attachments>
              {pending.map((a) => (
                <span key={a.id} className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-3 px-2 py-1 text-xs" data-pending-attachment={a.id}>
                  <Paperclip size={12} />{a.filename} <span className="text-text-2">{formatBytes(a.size)}</span>
                  <button type="button" onClick={() => setPending((p) => p.filter((x) => x.id !== a.id))} aria-label={t('Remove attachment')} className="text-text-2 hover:text-danger"><X size={12} /></button>
                </span>
              ))}
              {uploading && <span className="text-xs text-text-2">{t('Uploading…')}</span>}
            </div>
          )}
          <WebBotSuggestions draft={draft} onPick={(v) => setDraft(v)} />
          <div className="flex items-end gap-2 rounded-xl bg-bg-3 border border-line px-3 py-2 focus-within:border-text-2 transition"
            onDragOver={(e) => { if (canAttach) e.preventDefault() }}
            onDrop={(e) => { if (e.dataTransfer?.files?.length) { e.preventDefault(); void addFiles(e.dataTransfer.files) } }}
          >
            <input ref={fileRef} type="file" multiple className="hidden" onChange={(e) => { if (e.target.files) void addFiles(e.target.files); e.target.value = '' }} data-attach-input />
            <button type="button" onClick={() => fileRef.current?.click()} disabled={!canAttach} className="shrink-0 h-8 w-8 rounded-lg flex items-center justify-center border border-line bg-bg-4 text-text-0 hover:bg-text-0 hover:text-bg-0 disabled:opacity-40" title={canAttach ? t('Attach files') : t('You need Attach Files to upload files here')} aria-label={t('Attach files')} data-attach-btn><Paperclip size={16} /></button>
            <button
              type="button"
              onClick={toggleMic}
              disabled={!canSend}
              className={`shrink-0 h-8 w-8 rounded-lg flex items-center justify-center border transition disabled:opacity-40 ${
                listening
                  ? 'border-danger bg-danger text-white'
                  : 'border-line bg-bg-4 text-text-0 hover:bg-text-0 hover:text-bg-0'
              }`}
              title={listening ? t('Stop listening') : t('Voice input')}
              aria-label={listening ? t('Stop listening') : t('Voice input')}
              aria-pressed={listening}
              data-composer-mic
            >
              {listening ? <MicOff size={16} /> : <Mic size={16} />}
            </button>
            <textarea value={draft} onChange={(e) => setDraft(e.target.value)} disabled={!canSend} rows={1}
              onPaste={(e) => { const fs = Array.from(e.clipboardData?.files ?? []); if (fs.length) { e.preventDefault(); void addFiles(fs) } }} onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); submit() } }}
              placeholder={canSend ? (isDm ? t('Message {name}', { name: title }) : t('Message #{name} — @mention a bot to bring it in', { name: channel.name })) : t('You do not have permission to send messages here')}
              className="composer-input flex-1 resize-none bg-transparent outline-none text-[15px] leading-[22px] max-h-40 py-1 placeholder:text-text-2" data-composer />
            <button
              type="button"
              onClick={() => setSendRaw((v) => !v)}
              disabled={!canSend}
              aria-pressed={sendRaw}
              title={t('Send as written: skip rewriting this message')}
              className={'shrink-0 h-8 rounded-lg border px-2 text-xs transition ' + (sendRaw ? 'border-accent bg-accent text-white' : 'border-line bg-bg-4 text-text-2 hover:text-text-0')}
              data-composer-raw
            >
              {t('As written')}
            </button>
            <button
              type="button"
              onClick={submit}
              disabled={(!draft.trim() && pending.length === 0) || !canSend}
              className="shrink-0 h-8 w-8 rounded-lg flex items-center justify-center bg-text-0 text-bg-0 hover:opacity-90 disabled:opacity-30 transition"
              aria-label={t('Send')}
              data-composer-send
            >
              <SendHorizontal size={16} />
            </button>
          </div>
        </div>
      </section>
      {isBotDm && partner && historyOpen && (
        <aside className="w-[300px] shrink-0 border-l border-line bg-bg-1 flex flex-col min-h-0" aria-label={t('Chat history')} data-bot-history-drawer>
          <div className="h-12 shrink-0 px-3 flex items-center justify-between border-b border-line bg-bg-0">
            <span className="text-sm font-semibold text-text-0 flex items-center gap-1.5">
              <History size={15} />
              {t('History with {name}', { name: partner.display_name })}
            </span>
            <button type="button" onClick={() => setHistoryOpen(false)} className="rounded p-1 text-text-2 hover:text-text-0" aria-label={t('Close history')}>
              <X size={16} />
            </button>
          </div>
          <div className="p-3 border-b border-line bg-bg-2">
            <div className="relative">
              <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-text-2" />
              <input
                value={historyQuery}
                onChange={(e) => setHistoryQuery(e.target.value)}
                placeholder={t('Search past chats…')}
                className="input pl-8 py-1.5 text-xs"
                data-bot-history-search
              />
            </div>
          </div>
          <div className="flex-1 overflow-y-auto p-3 space-y-4">
            {historyLoading && <p className="text-xs text-text-2">{t('Searching…')}</p>}
            {historyQuery.trim() && historyData && (
              <div className="space-y-1.5">
                <div className="text-[10px] font-bold uppercase tracking-wider text-text-2 px-1">
                  {t('Matching messages')} ({historyData.matches.length})
                </div>
                {historyData.matches.length === 0 ? (
                  <p className="text-xs text-text-2 px-1">{t('No messages matched that search.')}</p>
                ) : (
                  historyData.matches.map((m) => (
                    <button
                      key={m.message_id}
                      type="button"
                      onClick={() => navigate(`/channels/@me/${m.channel_id}`)}
                      className="w-full text-left rounded-lg border border-line bg-bg-3 p-2 hover:bg-bg-4 transition"
                    >
                      <div className="flex items-center justify-between gap-2 text-[10px] text-text-2">
                        <span className="font-semibold text-text-1">{m.author_name}</span>
                        <span>{formatTime(m.created_at)}</span>
                      </div>
                      <p className="mt-0.5 text-xs text-text-0 line-clamp-2">{localizedReply(m.content, users[m.author_id]?.account_type === 'agent')}</p>
                    </button>
                  ))
                )}
              </div>
            )}
            <div className="space-y-1.5">
              <div className="text-[10px] font-bold uppercase tracking-wider text-text-2 px-1">
                {t('Conversations')} ({historyData?.threads.length ?? 0})
              </div>
              {(!historyData || historyData.threads.length === 0) && !historyLoading && (
                <p className="text-xs text-text-2 px-1">{t('No past conversations yet.')}</p>
              )}
              {historyData?.threads.map((th) => {
                const active = th.channel_id === channelId
                return (
                  <button
                    key={th.channel_id}
                    type="button"
                    onClick={() => navigate(`/channels/@me/${th.channel_id}`)}
                    className={`w-full text-left rounded-lg border p-2.5 transition ${active ? 'border-text-0 bg-bg-4' : 'border-line bg-bg-3 hover:bg-bg-4'}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-text-0 truncate">{localizedThreadTitle(th.title)}</span>
                      <span className="text-[10px] text-text-2 shrink-0">{th.message_count}</span>
                    </div>
                    {th.preview && <p className="mt-0.5 text-[11px] text-text-2 truncate">{localizedPreview(th.preview)}</p>}
                  </button>
                )
              })}
            </div>
          </div>
        </aside>
      )}
      {searchOpen && <SearchPanel channelId={channelId} guildId={channel.guild_id} onClose={() => setSearchOpen(false)} />}
      {!isDm && channel.guild_id && membersOpen && <MemberList guildId={channel.guild_id} />}
      {botSettingsOpen && isBotDm && partner && <BotSettingsModal bot={partner} onClose={() => setBotSettingsOpen(false)} onDeleted={() => navigate('/office')} />}
    </div>
  )
}
