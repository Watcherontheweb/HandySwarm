import { fillMessage } from '../lib/translatedMessage'
import { memo, useState } from 'react'
import { Link } from '../lib/router'
import { Pencil, Pin, PinOff, SmilePlus, Trash2 } from '../lib/icons'
import { useStore } from '../store'
import type { Message, User } from '../lib/types'
import { renderMarkdown } from '../lib/markdown'
import { formatShortTime, formatTime } from '../lib/format'
import { memberColor, readableRoleColor, P, has } from '../lib/perms'
import { useTheme } from '../lib/theme'
import { effectivePerms } from '../lib/guardrails'
import { api } from '../lib/api'
import { t, useT } from '../lib/i18n'
import { localizedReply } from '../lib/systemReplies'
import Avatar, { AgentBadge, MinorBadge } from './Avatar'
import ToolCallCard from './ToolCallCard'
import AskUserCard from './AskUserCard'
import IntakePanel from './IntakePanel'
import ApprovalCard from './ApprovalCard'
import AppActionCard from './AppActionCard'
import ImageQualityCard from './ImageQualityCard'
import { JobCancelButton } from './JobControls'
import { FrontmanJobCard, FrontmanResult } from './FrontmanJobCard'
import Reactions, { EmojiPicker } from './Reactions'
import Confirm from './Confirm'
import AttachmentList from './AttachmentList'
import { suggestReactions } from '../lib/suggestReactions'
import { recordEmoji } from '../lib/recentEmoji'

/** One message row, either the start of an author group or a grouped continuation. */

function modelLabel(message: Message, author: User): string {
  if (message.model === 'auto' || message.model === 'local-default' || message.model === 'party-line') return t('Party line')
  if (message.model) return message.model
  const model = author.agent?.model
  if (model === 'auto' || model === 'local-default') return t('Party line')
  return model ?? ''
}

function MessageItem({ m, grouped, guildId }: { m: Message; grouped: boolean; guildId: string | null }) {
  const t = useT()
  const author = useStore((state) => state.users[m.author_id])
  const job = useStore((state) => (m.job_id ? state.jobs[m.job_id] : undefined))
  const hiddenBackgroundStream = Boolean(job && (job.project === 'Lead model background' || job.project === 'Frontman background') && m.kind !== 'frontman_job' && m.kind !== 'frontman_result')
  const meId = useStore((state) => state.meId)
  const me = useStore((state) => (state.meId ? state.users[state.meId] : undefined))
  const pushToast = useStore((state) => state.pushToast)
  const replaceMessage = useStore((state) => state.replaceMessage)
  const guild = useStore((state) => (guildId ? state.guilds[guildId] : undefined))
  const roles = useStore((state) => (guildId ? state.roles[guildId] : undefined))
  const members = useStore((state) => (guildId ? state.members[guildId] : undefined))
  const users = useStore((state) => state.users)
  const theme = useTheme()
  const rawColor = useStore((state) => (guildId ? memberColor(state.roles[guildId] ?? {}, state.members[guildId]?.[m.author_id]) : null))
  const color = readableRoleColor(rawColor, theme)
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState('')
  const [picker, setPicker] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [cancellingJob, setCancellingJob] = useState(false)

  if (!author) return null

  const agent = author.account_type === 'agent'
  const mine = m.author_id === meId
  let canManage = false
  if (guild && meId && members?.[meId]) {
    const effective = effectivePerms({ guild, roles: roles ?? {}, members, users }, meId).effective
    canManage = has(effective, P.MANAGE_MESSAGES) || has(effective, P.ADMINISTRATOR) || guild.owner_id === meId
  }
  if (me?.is_minor || me?.account_profile === 'kid') canManage = false

  const canEdit = mine && !m.archived && !m.streaming && m.kind !== 'approval'
  const canDelete = (mine || canManage) && !m.streaming
  const messagePath = '/channels/' + m.channel_id + '/messages/' + m.id
  const shown = m.content === '\u200b' ? '' : m.content

  const report = (error: unknown) => pushToast((error as Error).message, 'error')

  const reactedWith = (emoji: string) => Boolean(m.reactions?.find((reaction) => reaction.emoji === emoji)?.me)

  const toggleReaction = (emoji: string, reacted: boolean) => {
    const path = messagePath + '/reactions/' + encodeURIComponent(emoji)
    recordEmoji(emoji)
    const request = reacted ? api.delete<Message>(path) : api.put<Message>(path)
    void request.then((row) => { if (row?.id) replaceMessage(row) }).catch(report)
  }

  const saveEdit = () => {
    const next = draft.trim()
    if (!next || next === m.content) {
      setEditing(false)
      return
    }
    void api.patch(messagePath, { content: next }).then(() => setEditing(false)).catch(report)
  }

  const deleteMessage = () => { void api.delete(messagePath).catch(report) }

  const togglePin = () => {
    const path = '/channels/' + m.channel_id + '/pins/' + m.id
    void (m.pinned ? api.delete(path) : api.put(path)).catch(report)
  }

  if (m.deleted) {
    return (
      <div className="group relative flex px-4 py-0.5" data-message={m.id} data-message-deleted="1">
        <span className="w-[56px] shrink-0" />
        <i className="text-xs text-text-2">{t('Message deleted')}</i>
      </div>
    )
  }

  const editor = (
    <div className="mt-1" data-message-editor={m.id}>
      <textarea
        value={draft}
        onChange={(event) => setDraft(event.target.value)}
        rows={2}
        autoFocus
        onKeyDown={(event) => {
          if (event.key === 'Enter' && !event.shiftKey) {
            event.preventDefault()
            saveEdit()
          }
          if (event.key === 'Escape') setEditing(false)
        }}
        className="w-full resize-none rounded-lg border border-line bg-bg-3 px-3 py-2 text-[15px] outline-none focus:border-text-2"
        data-message-edit-input
      />
      <div className="text-xs text-text-2">
        {fillMessage(t('escape to {action}'), { action: <button type="button" className="text-accent hover:underline" onClick={() => setEditing(false)}>{t('cancel')}</button> })}
        {' • '}
        {fillMessage(t('enter to {action}'), { action: <button type="button" className="text-accent hover:underline" onClick={saveEdit}>{t('save')}</button> })}
      </div>
    </div>
  )

  const empty = !shown && !m.streaming && !m.attachments?.length
  const waitingLabel =
    m.streaming && !shown
      ? job?.phase === 'model_busy'
        ? t('Model is busy with another request — waiting for a free slot…')
        : job?.phase === 'peer_model_busy'
          ? t('The paired computer’s model is busy with another request — waiting for a free slot…')
          : job?.phase === 'image_busy'
            ? t('The image model is busy — waiting for it to finish the earlier image…')
            : job?.phase === 'waiting_for_model'
            ? t('Waiting for the model to start replying…')
            : null
      : null
  const content = (
    <>
      {m.kind === 'frontman_job' && m.job_id ? (
        <FrontmanJobCard jobId={m.job_id} title={m.content} />
      ) : m.kind === 'frontman_result' ? (
        <FrontmanResult content={shown ?? ''} />
      ) : (
      <>
      <div className={'msg-content text-text-0' + (m.streaming ? ' stream-caret' : '')}>
        {shown ? renderMarkdown(localizedReply(shown, agent)) : waitingLabel ? <span className="text-xs italic text-text-2" data-waiting-phase={job?.phase}>{waitingLabel}</span> : empty ? <i className="text-text-2">{t('(empty)')}</i> : null}
        {m.edited_at && <span className="ml-1 text-[10px] text-text-2" data-edited title={new Date(m.edited_at).toLocaleString()}>({t('edited')})</span>}
        {m.pinned && <span className="ml-1 inline-flex items-center gap-0.5 text-[10px] text-warn" data-pinned><Pin size={10} />{t('pinned')}</span>}
      </div>
      </>
      )}
      {m.attachments && m.attachments.length > 0 && <AttachmentList items={m.attachments} />}
      {m.intake && <IntakePanel view={m.intake} channelId={m.channel_id} meId={meId ?? undefined} />}
      {m.tools_unsupported && (
        <div className="msg-tool-calls mt-1.5 max-w-[580px] rounded-md border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-2" role="status" data-msg-tools-unsupported>
          {t('This model does not support tools, so this bot can only reply with text.')}
        </div>
      )}
      {m.tool_calls && m.tool_calls.length > 0 && (
        <div className="msg-tool-calls flex flex-col gap-1" data-tool-call-list>
          {m.tool_calls.map((call) => (call.name === 'image_quality_choice' || call.name === 'image_quality_result') ? (
            <ImageQualityCard key={call.id} call={call} channelId={m.channel_id} messageId={m.id} canDecide={Boolean(meId) && call.requester_id === meId} />
          ) : call.name === 'app_action' ? (
            <AppActionCard key={call.id} call={call} canDecide={Boolean(meId) && (!call.requester_id || call.requester_id === meId)} />
          ) : call.name === 'ask_user' ? (
            <AskUserCard key={call.id} call={call} jobId={call.job_id || m.job_id || ''} canAnswer={Boolean(meId) && (!call.requester_id || call.requester_id === meId)} />
          ) : (
            <ToolCallCard
              key={call.id}
              call={call.job_id ? call : (m.job_id ? { ...call, job_id: m.job_id } : call)}
              viewerIsMinor={Boolean(me?.is_minor || me?.account_profile === 'kid')}
              users={users}
              authorId={m.author_id}
              cancelling={cancellingJob}
              onCancel={(jobId) => {
                setCancellingJob(true)
                void api.post('/jobs/' + jobId + '/cancel')
                  .then(() => pushToast(t('Canceling {id}', { id: jobId })))
                  .catch((ex) => pushToast((ex as Error).message, 'error'))
                  .finally(() => setCancellingJob(false))
              }}
            />
          ))}
        </div>
      )}
      {m.kind === 'approval' && m.approval_id && <ApprovalCard approvalId={m.approval_id} />}
      {m.job_id && m.kind !== 'frontman_job' && m.kind !== 'frontman_result' && <JobCancelButton jobId={m.job_id} compact />}
      <Reactions m={m} onToggle={toggleReaction} onPick={() => setPicker(true)} />
    </>
  )

  const quick = ['👍', '👎', agent ? '🔁' : '😂']
  const toolbar = !m.streaming && !editing && (
    <div className="absolute -top-3 right-4 z-10 hidden items-center gap-0.5 rounded-lg border border-line bg-bg-1 p-0.5 shadow group-hover:flex focus-within:flex" data-message-actions={m.id}>
      {quick.map((emoji) => (
        <button key={emoji} type="button" onClick={() => toggleReaction(emoji, reactedWith(emoji))} className="h-7 w-7 rounded-md text-base hover:bg-bg-3" title={emoji === '👍' ? t('Approve') : emoji === '👎' ? t('No') : emoji === '🔁' ? t('Redo') : emoji} data-quick-reaction={emoji}>{emoji}</button>
      ))}
      {agent && <button type="button" onClick={() => toggleReaction('❓', reactedWith('❓'))} className="h-7 w-7 rounded-md text-base hover:bg-bg-3" title={t('Explain more')} data-quick-reaction="❓">❓</button>}
      <button type="button" onClick={() => setPicker((open) => !open)} className="h-7 w-7 rounded-md text-text-2 hover:bg-bg-3 hover:text-text-0 flex items-center justify-center" title={t('Add reaction')} aria-label={t('Add reaction')} data-react-more><SmilePlus size={16} /></button>
      {canEdit && <button type="button" onClick={() => { setDraft(shown); setEditing(true) }} className="h-7 w-7 rounded-md text-text-2 hover:bg-bg-3 hover:text-text-0 flex items-center justify-center" title={t('Edit')} aria-label={t('Edit')} data-message-edit><Pencil size={15} /></button>}
      {canManage && <button type="button" onClick={togglePin} className="h-7 w-7 rounded-md text-text-2 hover:bg-bg-3 hover:text-text-0 flex items-center justify-center" title={m.pinned ? t('Unpin') : t('Pin')} aria-label={m.pinned ? t('Unpin') : t('Pin')} data-message-pin>{m.pinned ? <PinOff size={15} /> : <Pin size={15} />}</button>}
      {canDelete && <button type="button" onClick={() => setConfirmDelete(true)} className="h-7 w-7 rounded-md text-text-2 hover:bg-bg-3 hover:text-danger flex items-center justify-center" title={t('Delete')} aria-label={t('Delete')} data-message-delete><Trash2 size={15} /></button>}
    </div>
  )

  const overlays = (
    <>
      {picker && <EmojiPicker suggestions={suggestReactions({ content: m.content }, 3)} onPick={(emoji) => toggleReaction(emoji, reactedWith(emoji))} onClose={() => setPicker(false)} />}
      {confirmDelete && <Confirm title={t('Delete message')} body={t('Are you sure you want to delete this message? This cannot be undone.')} confirmLabel={t('Delete')} danger onConfirm={deleteMessage} onClose={() => setConfirmDelete(false)} />}
    </>
  )

  const body = editing ? editor : content
  if (hiddenBackgroundStream) return null

  if (grouped) {
    return (
      <div className="group relative flex px-4 py-0.5 hover:bg-bg-3/40" data-message={m.id} data-author-type={author.account_type}>
        <span className="w-[56px] shrink-0 pt-1 text-[10px] text-text-2 opacity-0 group-hover:opacity-100 tabular-nums">{formatShortTime(m.created_at)}</span>
        <div className="min-w-0 flex-1">{body}</div>
        {toolbar}{overlays}
      </div>
    )
  }

  return (
    <div className="msg-group-start group relative flex px-4 py-0.5 hover:bg-bg-3/40 fade-in" data-message={m.id} data-author-type={author.account_type}>
      <div className="w-[56px] shrink-0 pt-0.5">
        {agent ? <Link to={'/agents/' + author.id}><Avatar user={author} size={40} /></Link> : <Avatar user={author} size={40} />}
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline gap-2 flex-wrap">
          {agent
            ? <Link to={'/agents/' + author.id} className="font-semibold hover:underline" style={{ color: color ?? undefined }}>{author.display_name}</Link>
            : <span className="font-semibold" style={{ color: color ?? undefined }}>{author.display_name}</span>}
          {agent && <AgentBadge small />}
          {agent && (m.model || author.agent) && <span className="text-[11px] text-text-2">{modelLabel(m, author)}</span>}
          {author.is_minor && <MinorBadge />}
          <span className="text-[11px] text-text-2" title={new Date(m.created_at).toLocaleString()}>{formatTime(m.created_at)}</span>
        </div>
        {body}
      </div>
      {toolbar}{overlays}
    </div>
  )
}

export default memo(MessageItem)
