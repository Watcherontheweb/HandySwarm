import type { Channel, User } from './types'

export interface DirectContact {
  id: string
  display_name: string
  avatar_color: string
  account_type: string
}

/** Existing one-on-one conversations involving this user, limited to permitted contacts. */
export function directConversations(channels: Record<string, Channel>, users: Record<string, User>, meId: string | null, contacts: DirectContact[]): Array<{ channel: Channel; name: string; partner: string; type: string }> {
  if (!meId) return []
  const allowed = new Map(contacts.map((c) => [c.id, c]))
  const out: Array<{ channel: Channel; name: string; partner: string; type: string }> = []
  for (const channel of Object.values(channels)) {
    const recipients = channel.recipients ?? []
    if (channel.kind !== 'dm' || recipients.length !== 2 || !recipients.includes(meId)) continue
    const partner = recipients.find((id) => id !== meId)
    if (!partner) continue
    const contact = allowed.get(partner)
    if (!contact) continue
    const base = contact.display_name || users[partner]?.display_name || partner
    out.push({ channel, name: channel.name ? base + ' — ' + channel.name : base, partner, type: contact.account_type })
  }
  return out.sort((a, b) => a.name.localeCompare(b.name) || a.channel.id.localeCompare(b.channel.id))
}
