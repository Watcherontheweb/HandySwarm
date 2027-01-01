import { HelpCircle } from '../lib/icons'
import Modal from './Modal'
import { useT } from '../lib/i18n'
import { restartTour } from '../lib/featureTour'
import { openSupportLater } from '../lib/supportNavigation'

const TOPICS: Array<{ title: string; body: string[] }> = [
  { title: 'Bots, Agents and Models', body: [
    'A Bot is who you chat with. You give it a name and a personality, and it answers you in a chat.',
    'A Model is the AI brain that writes the answers. You can download models from the Model Library and choose which one a bot uses.',
    'An Agent is add-on software (for example a coding helper) that can use tools and do multi-step jobs for you. Agents work under the permissions you set.',
  ] },
  { title: 'Bot Control', body: [
    'Open Bot Control on the left to manage your bots and start a chat with one.',
  ] },
  { title: 'Direct Messages', body: [
    'Direct Messages, just above Workspaces, lists your one-on-one chats with people and bots.',
    'Select + New direct message to choose a person or a bot. The list shows only the people and bots you are allowed to message.',
  ] },
  { title: 'Adding computers on your home network', body: [
    'Open Swarm, then Add a Computer. HandySwarm looks for other HandySwarm computers on your home network and lets you pair them so they can share work.',
    'Each computer must allow HandySwarm through its firewall the first time.',
  ] },
  { title: 'System tray', body: [
    'In General Settings (the gear button on the left), turn on Start hidden every time to start HandySwarm in the system tray whenever it opens. Turn it off to show the window at startup again.',
    'Hide now only hides the current window. The swarm keeps running, and these settings only affect the computer using the desktop app.',
    'To bring the window back, click the HandySwarm tray icon (on some Linux desktops, use its menu), or open HandySwarm again.',
  ] },
  { title: 'Your Backup key and passkeys', body: [
    'Your Backup key is a list of words you write down and keep safe, like a wallet recovery phrase. You set it up during first-time setup, and you can make a new one in General Settings.',
    'A passkey lets you sign in with your fingerprint, face, PIN or a security key instead of a password.',
  ] },
  { title: 'Where settings live', body: [
    'General Settings (the gear button on the left) holds language, appearance, system tray options, Backup key, and the idle lock (shown when you sign in with a passkey).',
    'Specialized settings stay on their own pages: Bot personality on each bot, Task Routing on the Task Routing page, swarm controls on the Swarm page, and voice on the Voice page.',
  ] },
]

export default function HelpModal({ onClose }: { onClose: () => void }) {
  const t = useT()
  return (
    <Modal title={t('Help')} onClose={onClose} width="max-w-2xl">
      <div className="space-y-4 p-1" data-help-modal>
        <p className="flex items-center gap-2 text-sm text-text-1"><HelpCircle size={18} className="text-accent" /> {t('Quick answers to common questions.')}</p>
        {TOPICS.map((tp) => (
          <section key={tp.title} className="rounded-lg border border-line bg-bg-0/60 p-3" data-help-topic>
            <h3 className="text-sm font-bold text-text-0">{t(tp.title)}</h3>
            {tp.body.map((b) => <p key={b} className="mt-1 text-sm text-text-1">{t(b)}</p>)}
          </section>
        ))}
        <div className="flex flex-wrap gap-2">
          <button type="button" data-help-report-bug onClick={() => { onClose(); openSupportLater('bug') }} className="rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white">{t('Report a bug')}</button>
          <button type="button" data-help-contribute onClick={() => { onClose(); openSupportLater('contribute') }} className="rounded-md border border-line bg-bg-3 px-3 py-1.5 text-sm font-semibold text-text-0">{t('Contribute')}</button>
        </div>
        <button type="button" data-restart-tour onClick={() => { onClose(); restartTour() }} className="rounded-md border border-line bg-bg-3 px-3 py-1.5 text-sm font-semibold text-text-0 hover:border-text-0">{t('Restart the tour')}</button>
        <p className="pt-1 text-xs text-text-2" data-release-label>HandySwarm 0.1 alpha</p>
      </div>
    </Modal>
  )
}
