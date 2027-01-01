import { useState } from 'react'
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleSlash,
  Clock,
  Loader2,
  ShieldAlert,
  Square,
  Wrench,
  XCircle,
} from '../lib/icons'
import { looksBinaryText, normalizeToolStatus, toolActionSummary, type NormalizedToolStatus } from '../lib/chatTools'
import { useT } from '../lib/i18n'
import type { ToolCall, User } from '../lib/types'

const LONG_OUTPUT_CHARS = 320
const LONG_OUTPUT_LINES = 6

function statusMeta(status: NormalizedToolStatus, t: ReturnType<typeof useT>) {
  switch (status) {
    case 'running':
      return {
        label: t('Running'),
        icon: <Loader2 size={14} className="animate-spin text-text-0 shrink-0" aria-hidden="true" />,
        badge: 'bg-bg-3 text-text-0 border-line',
        tone: 'text-text-1',
      }
    case 'waiting':
      return {
        label: t('Waiting for approval'),
        icon: <Clock size={14} className="text-warn shrink-0" aria-hidden="true" />,
        badge: 'bg-warn/15 text-warn border-warn/40',
        tone: 'text-warn',
      }
    case 'approved':
      return {
        label: t('Approved'),
        icon: <CheckCircle2 size={14} className="text-success shrink-0" aria-hidden="true" />,
        badge: 'bg-success/15 text-success border-success/40',
        tone: 'text-success',
      }
    case 'denied':
      return {
        label: t('Denied'),
        icon: <CircleSlash size={14} className="text-danger shrink-0" aria-hidden="true" />,
        badge: 'bg-danger/15 text-danger border-danger/40',
        tone: 'text-danger',
      }
    case 'expired':
      return {
        label: t('Expired'),
        icon: <Clock size={14} className="text-text-2 shrink-0" aria-hidden="true" />,
        badge: 'bg-bg-3 text-text-2 border-line',
        tone: 'text-text-2',
      }
    case 'failed':
      return {
        label: t('Failed'),
        icon: <XCircle size={14} className="text-danger shrink-0" aria-hidden="true" />,
        badge: 'bg-danger/15 text-danger border-danger/40',
        tone: 'text-danger',
      }
    case 'cancelled':
      return {
        label: t('Cancelled'),
        icon: <Square size={13} className="text-text-2 shrink-0" aria-hidden="true" />,
        badge: 'bg-bg-3 text-text-2 border-line',
        tone: 'text-text-2',
      }
    case 'blocked':
      return {
        label: t('Blocked'),
        icon: <ShieldAlert size={14} className="text-warn shrink-0" aria-hidden="true" />,
        badge: 'bg-warn/15 text-warn border-warn/40',
        tone: 'text-warn',
      }
    case 'finished':
    default:
      return {
        label: t('Finished'),
        icon: <CheckCircle2 size={14} className="text-success shrink-0" aria-hidden="true" />,
        badge: 'bg-success/15 text-success border-success/40',
        tone: 'text-text-1',
      }
  }
}

export interface ToolCallCardProps {
  call: ToolCall
  viewerIsMinor?: boolean
  users?: Record<string, User>
  authorId?: string
  onCancel?: (jobId: string) => void
  cancelling?: boolean
}

export default function ToolCallCard({
  call,
  viewerIsMinor = false,
  users,
  authorId,
  onCancel,
  cancelling = false,
}: ToolCallCardProps) {
  const t = useT()
  const [expanded, setExpanded] = useState(false)
  const [showFullOutput, setShowFullOutput] = useState(false)

  const norm = normalizeToolStatus(call.status)
  const meta = statusMeta(norm, t)
  const summary = toolActionSummary(call, t)
  let rawOutput = call.detail || call.result || ''
  if (norm === 'cancelled' && (rawOutput === 'canceled' || rawOutput === 'cancelled')) {
    rawOutput = t('This step was stopped before it finished.')
  }
  const isBinary = call.is_binary === true || looksBinaryText(rawOutput)
  const outputLines = rawOutput ? rawOutput.split('\n') : []
  const isLongOutput =
    !isBinary &&
    (call.truncated === true || rawOutput.length > LONG_OUTPUT_CHARS || outputLines.length > LONG_OUTPUT_LINES)
  const previewOutput =
    !showFullOutput && isLongOutput
      ? (outputLines.length > LONG_OUTPUT_LINES
          ? outputLines.slice(0, LONG_OUTPUT_LINES).join('\n')
          : rawOutput.slice(0, LONG_OUTPUT_CHARS)) + '…'
      : rawOutput

  const canCancel = (norm === 'running' || norm === 'waiting') && Boolean(call.job_id) && Boolean(onCancel)
  const requesterName = call.requester_id ? users?.[call.requester_id]?.display_name : undefined
  const botId = call.agent_id ?? authorId
  const botName = botId ? users?.[botId]?.display_name : undefined
  const showGuardianSummary =
    norm === 'waiting' && !viewerIsMinor && Boolean(call.for_minor || call.requester_id || call.action_preview)
  const showChildWaiting = norm === 'waiting' && viewerIsMinor

  const durationText =
    call.duration_ms != null && norm !== 'running' && norm !== 'waiting'
      ? call.duration_ms < 1000
        ? String(call.duration_ms) + 'ms'
        : (call.duration_ms / 1000).toFixed(1) + 's'
      : null

  return (
    <section
      className="mt-1.5 w-full max-w-full rounded-lg border border-line bg-bg-1 text-[13px] overflow-hidden"
      data-tool-call={norm}
      data-tool-call-id={call.id}
      aria-label={t('Tool step: {summary} ({status})', { summary, status: meta.label })}
    >
      <div className="flex flex-wrap items-center gap-2 px-3 py-2">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded ? 'true' : 'false'}
          data-tool-expand={call.id}
          className="flex min-w-0 flex-1 items-center gap-2 text-left rounded focus:outline-none focus:ring-2 focus:ring-accent/60" style={{ minWidth: "min(180px, 100%)" }}
        >
          {expanded ? (
            <ChevronDown size={14} className="text-text-2 shrink-0" aria-hidden="true" />
          ) : (
            <ChevronRight size={14} className="text-text-2 shrink-0" aria-hidden="true" />
          )}
          <Wrench size={13} className="text-text-2 shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 font-medium text-text-0" style={{ overflowWrap: "break-word" }}>{summary}</span>
        </button>

        <div className="flex flex-wrap items-center gap-1.5">
          <span
            className={'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ' + meta.badge}
            data-tool-status-badge={norm}
          >
            {meta.icon}
            <span>{meta.label}</span>
          </span>
          {durationText && (
            <span className="text-[11px] tabular-nums text-text-2">{durationText}</span>
          )}
          {canCancel && call.job_id && onCancel && (
            <button
              type="button"
              disabled={cancelling}
              onClick={() => onCancel(call.job_id!)}
              data-tool-cancel={call.id}
              aria-label={t('Cancel tool step')}
              className="inline-flex items-center gap-1 rounded-md border border-line bg-bg-0 px-2 py-0.5 text-[11px] font-medium text-text-1 hover:border-danger hover:text-danger disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-danger/50"
            >
              <Square size={10} aria-hidden="true" />
              <span>{t('Cancel')}</span>
            </button>
          )}
        </div>
      </div>

      {showChildWaiting && (
        <div
          className="border-t border-line bg-bg-0/60 px-3 py-2 text-xs text-text-1"
          role="status"
          data-tool-child-waiting={call.id}
        >
          {t('Waiting for a parent to approve this step.')}
        </div>
      )}

      {showGuardianSummary && (
        <div
          className="border-t border-line bg-warn/10 px-3 py-2 text-xs text-text-0 space-y-1"
          role="status"
          data-tool-guardian-summary={call.id}
        >
          <div className="font-semibold text-warn">{t('Approval needed')}</div>
          {requesterName && (
            <div>
              <span className="text-text-2">{t('Requested by')}: </span>
              <span className="font-medium text-text-0">{requesterName}</span>
            </div>
          )}
          {botName && (
            <div>
              <span className="text-text-2">{t('Bot name')}: </span>
              <span className="font-medium text-text-0">{botName}</span>
            </div>
          )}
          <div>
            <span className="text-text-2">{t('What will happen')}: </span>
            <span className="font-medium text-text-0">{call.action_preview || summary}</span>
          </div>
        </div>
      )}

      {expanded && (
        <div
          className="border-t border-line bg-bg-0/70 px-3 py-2 space-y-2 text-xs"
          data-tool-details={call.id}
        >
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-[11px] text-text-2">
            <span>
              {t('Tool')}: <code className="font-mono text-text-0">{call.name}</code>
            </span>
            {call.args && (
              <span className="">
                {t('Input')}: <code className="font-mono text-text-1">{call.args}</code>
              </span>
            )}
          </div>

          {norm === 'running' ? (
            <div className="text-text-2">{t('Working on this step…')}</div>
          ) : isBinary ? (
            <div
              className="rounded border border-line bg-bg-1 px-2.5 py-2 text-text-1"
              data-tool-binary-notice={call.id}
            >
              {call.binary_bytes != null
                ? t('Binary output ({bytes} bytes) cannot be shown as text.', { bytes: call.binary_bytes })
                : t('Binary output cannot be shown as text.')}
            </div>
          ) : rawOutput ? (
            <div className="space-y-1.5">
              <pre
                className={'whitespace-pre-wrap  rounded border border-line bg-bg-1 p-2 font-mono text-[12px] max-h-64 overflow-y-auto ' + meta.tone}
                data-tool-output={call.id}
              >
                {previewOutput}
              </pre>
              {isLongOutput && (
                <button
                  type="button"
                  onClick={() => setShowFullOutput((v) => !v)}
                  data-tool-output-toggle={call.id}
                  className="text-[11px] font-medium text-text-0 underline hover:opacity-80 focus:outline-none focus:ring-2 focus:ring-accent/50 rounded"
                >
                  {showFullOutput ? t('Show less') : t('Show full output')}
                </button>
              )}
            </div>
          ) : (
            <div className="text-text-2">{t('No additional output.')}</div>
          )}
        </div>
      )}
    </section>
  )
}
