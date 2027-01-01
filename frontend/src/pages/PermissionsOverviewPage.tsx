import { Link } from '../lib/router'
import { Bot, Globe, ShieldCheck, Users } from '../lib/icons'
import { useStore } from '../store'
import { useT } from '../lib/i18n'

/**
 * One overall permissions and guardrails view. It only shows and links: each workspace's and each bot's own
 * settings stay where they are and are edited there.
 */
export default function PermissionsOverviewPage() {
  const t = useT()
  const guilds = useStore((s) => s.guilds)
  const users = useStore((s) => s.users)
  const meId = useStore((s) => s.meId)
  const workspaces = Object.values(guilds)
  const bots = Object.values(users).filter((u) => u.account_type === 'agent' && (!u.owner_id || u.owner_id === meId))
  const card = 'rounded-xl border border-line bg-bg-1 p-5 space-y-3'
  const link = 'inline-flex rounded-md border border-line bg-bg-3 px-3 py-1.5 text-xs font-semibold text-text-0 hover:border-text-0'
  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-permissions-overview>
      <div className="mx-auto max-w-4xl space-y-5">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0"><ShieldCheck size={24} className="text-accent" />{t('Permissions & Workflow')}</h1>
          <p className="mt-1 text-sm text-text-2">{t('Everything that decides what people and bots may do, grouped by where it applies. Open a section to change it there.')}</p>
        </div>

        <section className={card} data-scope="global">
          <h2 className="flex items-center gap-2 text-base font-semibold text-text-0"><Globe size={18} className="text-accent" />{t('Whole app (global)')}</h2>
          <p className="text-sm text-text-2">{t('Rules for this whole HandySwarm install: Workflow protects computers and bots, and Permissions holds actions you approved ahead of time.')}</p>
          <div className="flex flex-wrap gap-2">
            <Link to="/swarm?tab=guardrails" className={link} data-overview-global-guardrails>{t('Workflow')}</Link>
            <Link to="/swarm?tab=grants" className={link} data-overview-global-grants>{t('Permissions')}</Link>
            <Link to="/approvals" className={link} data-overview-global-approvals>{t('Approvals for the whole app')}</Link>
          </div>
        </section>

        <section className={card} data-scope="workspace">
          <h2 className="flex items-center gap-2 text-base font-semibold text-text-0"><Users size={18} className="text-accent" />{t('Each workspace')}</h2>
          <p className="text-sm text-text-2">{t('Roles, members, guardrails and approvals for one workspace. These apply only inside that workspace.')}</p>
          {workspaces.length === 0 ? (
            <p className="text-sm text-text-1" data-overview-no-workspaces>{t('No workspace yet. Open Workspaces in the left bar and choose Add workspace.')}</p>
          ) : (
            <ul className="space-y-2">
              {workspaces.map((g) => (
                <li key={g.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2" data-overview-workspace={g.id}>
                  <span className="flex-1 font-semibold text-text-0">{g.name}</span>
                  <Link to={'/settings/' + g.id + '/roles'} className={link}>{t('Roles')}</Link>
                  <Link to={'/settings/' + g.id + '/members'} className={link}>{t('Members & bots')}</Link>
                  <Link to={'/settings/' + g.id + '/guardrails'} className={link}>{t('Guardrails')}</Link>
                  <Link to={'/settings/' + g.id + '/approvals'} className={link}>{t('Workspace approvals')}</Link>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className={card} data-scope="bot">
          <h2 className="flex items-center gap-2 text-base font-semibold text-text-0"><Bot size={18} className="text-accent" />{t('Each bot')}</h2>
          <p className="text-sm text-text-2">{t('Each bot has its own permission and approval setting, in its chat under Settings. It applies only to that bot.')}</p>
          {bots.length === 0 ? (
            <p className="text-sm text-text-1">{t('No bots yet.')}</p>
          ) : (
            <ul className="space-y-2">
              {bots.map((b) => (
                <li key={b.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2" data-overview-bot={b.id}>
                  <span className="flex-1 font-semibold text-text-0">{b.display_name}</span>
                  <Link to={'/channels/@me'} className={link}>{t('Open bot chats')}</Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  )
}
