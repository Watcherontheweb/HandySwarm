import { t } from './i18n'

/** Complete audit sentences. Each bracketed part chooses between entries with and without a target. */
export const AUDIT_SENTENCES: Record<string, string> = {
  "role.move": "{actor} moved [[role {target}§a role]]",
  "companion.bonus": "{actor} changed companion bonus time[[ for {target}§]]",
  "companion.child_notice": "{actor} recorded a child notice[[ for {target}§]]",
  "companion.chore_confirm": "{actor} confirmed a chore[[ for {target}§]]",
  "companion.digest.view": "{actor} viewed the activity report[[ for {target}§]]",
  "companion.digest.weekly.view": "{actor} viewed the weekly activity report[[ for {target}§]]",
  "companion.digest_delivered": "{actor} delivered an activity report[[ concerning {target}§]]",
  "companion.offline_code": "{actor} changed an offline code[[ for {target}§]]",
  "companion.plan": "{actor} updated a companion plan[[ for {target}§]]",
  "companion.plan_design": "{actor} opened the plan designer[[ for {target}§]]",
  "companion.plan_draft": "{actor} drafted a companion plan[[ for {target}§]]",
  "companion.retention": "{actor} changed data retention[[ for {target}§]]",
  "companion.time_request": "{actor} requested more time[[ for {target}§]]",
  "companion.weekly_digest_delivered": "{actor} delivered a weekly activity report[[ concerning {target}§]]",
  "dock.agent.lookup_grant": "{actor} allowed website lookups[[ for {target}§]]",
  "dock.agent.lookup_grant_refused": "{actor} was refused website lookup permission[[ for {target}§]]",
  "dock.agent.lookup_revoke": "{actor} removed website lookup permission[[ for {target}§]]",
  "dock.agent.lookup_revoke_failed": "{actor} could not remove website lookup permission[[ for {target}§]]",
  "dock.agent.lookup_revoke_refused": "{actor} was refused removal of website lookup permission[[ for {target}§]]",
  "dock.agent.unsandboxed_refused": "{actor} blocked unrestricted access[[ for {target}§]]",
  "job.dispatch": "{actor} sent a job[[ to {target}§]]",
  "workspace.create": "{actor} created [[workspace {target}§a workspace]]",
  "workspace.update": "{actor} updated [[workspace {target}§a workspace]]",
  "workspace.delete": "{actor} deleted [[workspace {target}§a workspace]]",
  "account.bootstrap": "{actor} set up the owner account[[ {target}§]]",
  "account.kid_attachments": "{actor} changed attachment settings[[ for {target}§]]",
  "account.profile": "{actor} updated the profile[[ of {target}§of an account]]",
  "approval.decide": "{actor} decided an approval[[ for {target}§]]",
  "bootstrap.secret_used": "{actor} used the initial setup code[[ for {target}§]]",
  "chat_access.update": "{actor} changed chat access[[ for {target}§]]",
  "backupkey.link": "{actor} checked the Backup key[[ for {target}§]]",
  "invite.create": "{actor} created an invitation[[ for {target}§]]",
  "job.cancel": "{actor} cancelled [[job {target}§a job]]",
  "job.hold": "{actor} put on hold [[the job {target}§a job]]",
  "job.recover": "{actor} recovered [[job {target}§a job]]",
  "job.reject": "{actor} rejected [[job {target}§a job]]",
  "job.resume": "{actor} resumed [[job {target}§a job]]",
  "job.tool_blocked": "{actor} blocked a tool[[ used by {target}§]]",
  "member.add": "{actor} added [[member {target}§a member]]",
  "member.enroll": "{actor} enrolled [[member {target}§a member]]",
  "member.remove": "{actor} removed [[member {target}§a member]]",
  "message.delete": "{actor} deleted a message[[ ({target})§]]",
  "passkey.register": "{actor} added a passkey[[ ({target})§]]",
  "passkey.revoke": "{actor} removed a passkey[[ ({target})§]]",
  "recovery.secret_used": "{actor} used a recovery key[[ for {target}§]]",
  "role.create": "{actor} created [[role {target}§a role]]",
  "role.delete": "{actor} deleted [[role {target}§a role]]",
  "role.update": "{actor} updated [[role {target}§a role]]",
  "room.create": "{actor} created [[room {target}§a room]]",
  "room.delete": "{actor} deleted [[room {target}§a room]]",
  "room.reorder": "{actor} reordered rooms[[ in {target}§]]",
  "room.update": "{actor} updated [[room {target}§a room]]",
  "template.apply": "{actor} applied [[template {target}§a template]]",
  "dock.agent.launch": "{actor} started [[docked agent {target}§a docked agent]]",
  "dock.agent.launch_failed": "{actor} could not start [[docked agent {target}§a docked agent]]",
  "dock.agent.launch_refused": "{actor} was refused permission to start [[docked agent {target}§a docked agent]]",
  "companion.activity.clear": "{actor} cleared companion activity[[ for {target}§]]",
  "companion.activity.view": "{actor} viewed companion activity[[ for {target}§]]",
  "companion.pair_offer": "{actor} offered to pair a companion[[ for {target}§]]",
  "companion.unpair": "{actor} unpaired a companion[[ ({target})§]]",
  "companion.plan_draft_approved": "{actor} approved a companion plan draft[[ for {target}§]]",
  "companion.plan_draft_refused": "{actor} refused a companion plan draft[[ for {target}§]]",
  "companion.plan_draft_rejected": "{actor} rejected a companion plan draft[[ for {target}§]]"
}

export function auditSentenceTemplate(action: string, hasTarget: boolean, translate: (s: string) => string = t): string {
  const known = Object.prototype.hasOwnProperty.call(AUDIT_SENTENCES, action) ? AUDIT_SENTENCES[action] : undefined
  let template: string
  if (!action) template = '{actor}[[ {target}§]]'
  else if (known) template = translate(known)
  else {
    template = translate('{actor} recorded an action: {action}[[ (target: {target})§]]')
  }
  return template.replace(/\[\[([^§]*?)(?:§([^\]]*?))?\]\]/g, (_whole, withTarget: string, withoutTarget: string) => hasTarget ? withTarget : (withoutTarget ?? ''))
}
