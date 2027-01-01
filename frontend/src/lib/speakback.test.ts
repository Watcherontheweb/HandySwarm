import { describe, expect, it } from 'vitest'
import { speechText } from './speakback'
import chat from '../components/ChatView.tsx?raw'
import item from '../components/MessageItem.tsx?raw'

describe('speakback', () => {
  it('turns a Markdown reply into plain words', () => {
    expect(speechText('**Hello** Kim! See [the guide](http://x) and `code`.\n- one\n- two')).toBe('Hello Kim! See the guide and code. one two')
    expect(speechText('```go\nfmt.Println()\n```Done')).toBe('code block omitted. Done')
  })
  it('is reachable from chat: a header switch that reads replies aloud across chats', () => {
    expect(chat).toContain('<ReadAloudToggle')
    expect(chat).toContain('useAutoSpeak(')
    expect(chat).toContain('useReadAloud')
    expect(item).not.toContain('<ListenButton')
  })
})
