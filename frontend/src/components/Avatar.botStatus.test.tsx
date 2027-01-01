import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import Avatar from './Avatar'

describe('bot presence across the interface', () => {
  it('does not mark a bot online before its model state is known', () => {
    const bot = { display_name: 'Garden Helper', avatar_color: '#336699', account_type: 'agent' as const, status: 'online' as const }
    const html = renderToStaticMarkup(<Avatar user={bot} presence />)
    expect(html).not.toContain('title="Online"')
    expect(html).toContain('title="Unknown"')
  })

  it('keeps the online indicator for a person', () => {
    const person = { display_name: 'Owner', avatar_color: '#336699', account_type: 'human' as const, status: 'online' as const }
    expect(renderToStaticMarkup(<Avatar user={person} presence />)).toContain('title="Online"')
  })
})
