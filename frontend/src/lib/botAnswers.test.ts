import { afterEach, describe, expect, it } from 'vitest'
import { ANSWER_CLASSES, ANSWER_GROUPS, groupedAnswers, type AnswerOption } from './botAnswers'
import { setLocale, t, SUPPORTED_LOCALES } from './i18n'
import routing from '../components/TaskRoutingList.tsx?raw'
import fields from '../components/AgentChoiceFields.tsx?raw'
import dropdown from '../components/AnswerDropdown.tsx?raw'

const options: AnswerOption[] = [
  { id: 'agent:direct', group: 'local', label: 'Local model' },
  { id: 'peer:a/b', group: 'paired', label: 'Remote coder' },
  { id: 'custom:mine', group: 'api', label: 'My agent' },
  { id: 'web:w', group: 'web', label: 'Website helper' },
]

describe('Bot answer choices', () => {
  afterEach(() => setLocale('en'))

  it('groups every choice and searches across groups', () => {
    const groups = groupedAnswers(options, '', t)
    expect(groups.map((g) => g.id).join(',')).toBe('local,paired,api,web')
    expect(groups.flatMap((g) => g.options.map((o) => o.id)).length).toBe(4)
    expect(groupedAnswers(options, 'CODER', t)[0].options[0].id).toBe('peer:a/b')
    expect(groupedAnswers(options, 'nothing here', t).length).toBe(0)
    expect(ANSWER_CLASSES.map((c) => c.id)).toContain('code')
  })

  it('keeps per-task routing in one place and links to it from bot settings', () => {
    expect(fields).not.toContain('ANSWER_CLASSES.map')
    expect(fields).toContain('data-answer-routing-link')
    expect(routing).toContain('data-routing-task')
    expect(fields).not.toContain('aria-pressed={agent === c.id}')
    expect(dropdown).toContain('<EnginePicker initialAdvanced')
  })

  it('translates question types and groups into every language', () => {
    const keys = [...ANSWER_CLASSES.map((c) => c.label), ...ANSWER_GROUPS.map((g) => g.label), 'Same as above', 'Bring your own agent']
    for (const locale of SUPPORTED_LOCALES) {
      const code = (typeof locale === 'string' ? locale : (locale as { code: string }).code) as Parameters<typeof setLocale>[0]
      if (code === 'en') continue
      setLocale(code)
      for (const k of keys) {
        if (k === 'Analysis' && (code === 'fr' || code === 'de')) continue
        expect({ code, k, missing: t(k) === k && !(k === 'Translation') }).toEqual({ code, k, missing: false })
      }
    }
  })
})
