import { afterEach, describe, expect, it } from 'vitest'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ModelServerKey from './ModelServerKey'
import type { FoundModelServer } from './ModelQuickSetup'
import { getLocale, setLocale } from '../lib/i18n'

const previous = getLocale()
afterEach(() => setLocale(previous))

describe('model server key file', () => {
  const path = 'C:\\AI Sandbox\\api.key'
  const render = (extra: Partial<FoundModelServer>) => renderToStaticMarkup(createElement(ModelServerKey, {
    server: { name: 'llama-server', endpoint: 'http://127.0.0.1:8080', api_path_prefix: '/v1', models: [], needs_key: true, ...extra },
    busy: false,
    onCheck: () => {},
  }))

  it('offers the startup key and shows its file path', () => {
    setLocale('en')
    const html = render({ has_startup_key: true, startup_key_file: path })
    expect(html).toContain('Key file: ' + path)
    expect(html).toContain('data-model-startup-key=')
    expect(html).toContain('type="password"')
  })

  it('keeps manual entry when the key file cannot be read', () => {
    setLocale('en')
    const html = render({ startup_key_file: path })
    expect(html).toContain('Could not read a key from ' + path + '. Enter the key manually.')
    expect(html).not.toContain('data-model-startup-key=')
    expect(html).toContain('data-model-key=')
  })

  it('preserves the existing direct key option', () => {
    setLocale('en')
    const html = render({ has_startup_key: true })
    expect(html).toContain('Use the key this server was started with')
    expect(html).not.toContain('data-model-startup-key-file')
  })
})
