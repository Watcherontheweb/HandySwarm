import { SmilePlus } from '../lib/icons'
import { useStore } from '../store'
import { useT } from '../lib/i18n'
import type { Message } from '../lib/types'

export const QUICK_REACTIONS = ['👍', '👎', '🔁', '❓', '😂', '❤️']

const EXTRA_REACTIONS = ['🎉', '🙏', '👀', '😢', '😮', '🔥', '✅', '🤔']

/** Short meaning shown in the tooltip, matching the low-token signal bots read. */
export function reactionMeaning(emoji: string): string {
  const plain = emoji.replace(/\uFE0F/g, '')
  if (plain === '👍') return 'approve'
  if (plain === '👎') return 'no'
  if (plain === '🔁' || plain === '🔄') return 'redo'
  if (plain === '❓' || plain === '❔') return 'explain more'
  return ''
}

export default function Reactions({ m, onToggle, onPick }: { m: Message; onToggle: (emoji: string, mine: boolean) => void; onPick: () => void }) {
  const t = useT()
  const users = useStore((s) => s.users)
  if (m.deleted) return null
  const list = m.reactions ?? []
  return (
    <div className="mt-1 flex flex-wrap items-center gap-1" data-reactions={m.id}>
      {list.map((reaction) => {
        const names = reaction.users.map((id) => users[id]?.display_name ?? id).join(', ')
        const meaning = reactionMeaning(reaction.emoji)
        const tone = reaction.me
          ? 'border-accent bg-accent/15 hover:bg-accent/25'
          : 'border-transparent bg-bg-3 hover:border-line'
        const countTone = reaction.me ? 'text-text-0' : 'text-text-1'
        return (
          <button
            key={reaction.emoji}
            type="button"
            onClick={() => onToggle(reaction.emoji, reaction.me)}
            data-reaction={reaction.emoji}
            data-reaction-me={reaction.me ? '1' : '0'}
            title={names + (meaning ? ' · ' + t(meaning) : '')}
            className={'h-[28px] flex items-center gap-1.5 rounded-lg border px-1.5 text-sm transition ' + tone}
          >
            <span className="text-[17px] leading-none">{reaction.emoji}</span>
            <span className={'text-[13px] font-semibold ' + countTone}>{reaction.count}</span>
          </button>
        )
      })}
      {list.length > 0 && (
        <button type="button" onClick={onPick} className="h-[28px] w-[30px] rounded-lg bg-bg-3 text-text-2 hover:text-text-0 flex items-center justify-center" aria-label={t('Add reaction')} title={t('Add reaction')} data-reaction-add>
          <SmilePlus size={16} />
        </button>
      )}
    </div>
  )
}

function uniqueEmoji(items: string[]): string[] {
  const out: string[] = []
  for (const item of items) if (out.indexOf(item) === -1) out.push(item)
  return out
}

/** Emoji chooser: quick bot signals first, then suggestions. */
export function EmojiPicker({ suggestions, onPick, onClose }: { suggestions: string[]; onPick: (e: string) => void; onClose: () => void }) {
  const t = useT()
  const choices = uniqueEmoji(QUICK_REACTIONS.concat(suggestions.filter((item) => QUICK_REACTIONS.indexOf(item) === -1), EXTRA_REACTIONS))
  return (
    <>
      <div className="fixed inset-0 z-40" onClick={onClose} />
      <div className="pop absolute right-2 top-6 z-50 grid grid-cols-6 gap-1 rounded-xl border border-line bg-bg-0 p-2 shadow-2xl" role="menu" aria-label={t('Pick a reaction')} data-emoji-picker>
        {choices.map((emoji) => {
          const meaning = reactionMeaning(emoji)
          return (
            <button
              key={emoji}
              type="button"
              role="menuitem"
              onClick={() => { onPick(emoji); onClose() }}
              className="h-8 w-8 rounded-md text-lg hover:bg-bg-3"
              title={meaning ? emoji + ' ' + t(meaning) : emoji}
              data-emoji-choice={emoji}
            >
              {emoji}
            </button>
          )
        })}
      </div>
    </>
  )
}
