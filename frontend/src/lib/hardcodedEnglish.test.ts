import { describe, expect, it } from 'vitest'
import { uiSources } from '../testRaw'
import { findHardcodedEnglish } from './hardcodedEnglish'

describe('hard-coded English lint', () => {
  it('finds no user-visible English that skips the translation function', () => {
    const hits = findHardcodedEnglish(uiSources(import.meta.url))
    expect(hits.map((h) => h.file + ':' + h.line + ' [' + h.kind + '] ' + h.text)).toEqual([])
  })

  it('flags a hard-coded string and accepts a translated one', () => {
    const bad = findHardcodedEnglish({ 'x.tsx': 'const a = <button title="Save changes" placeholder={ok ? "Type here" : t("Type here")}>Hello world</button>; pushToast("Saved it")' })
    expect(bad.map((h) => h.text).sort()).toEqual(['Hello world', 'Save changes', 'Saved it', 'Type here'])
    const good = findHardcodedEnglish({ 'x.tsx': 'const a = <button title={t("Save changes")}>{t("Hello world")}</button>' })
    expect(good).toEqual([])
  })
})
