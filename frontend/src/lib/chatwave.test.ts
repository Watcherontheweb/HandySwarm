import { describe, expect, it } from 'vitest'
import { suggestReactions } from './suggestReactions'
import { findTerms, searchTerms } from './searchHighlight'

describe('chat wave helpers', () => {
  it('suggests a thanks reaction', () => {
    expect(suggestReactions({ content: 'thank you for the help' })).toContain('🙏')
  })
  it('pulls search words and marks them', () => {
    expect(searchTerms('from:kim pineapple report')).toEqual(['pineapple', 'report'])
    expect(findTerms('A Pineapple report', ['pineapple'])).toEqual([[2, 11]])
  })
})
