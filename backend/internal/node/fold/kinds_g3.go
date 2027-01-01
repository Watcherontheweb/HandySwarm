package fold

// Gate 3 entry kind names (G3-01). These are string constants only: no kind is
// registered here and no behaviour is added. The owning slice registers and
// applies each kind. A constant is either new in Gate 3 or identical to a Gate
// 2 kind of the same meaning (rank.change, mode.switch, peer.approve,
// grant.reduce, grant.revoke); none collides with a Gate 2 kind of a different
// meaning.
const (
	// Quorum (plan 4.7, 4.8).
	KindQuorumChange         = "quorum.change"
	KindQuorumAck            = "quorum.ack"
	KindQuorumChangeWithdraw = "quorum.change_withdraw"
	KindQuorumTotalLoss      = "quorum.total_loss"

	// Rank, mode and peer approval (plan 4.5). rank.change, mode.switch and
	// peer.approve are the Gate 2 multi-user kinds, now real Gate 3 kinds.
	KindRankChange      = "rank.change"
	KindModeSwitch      = "mode.switch"
	KindPeerApprove     = "peer.approve"
	KindCoownerRetire   = "coowner.retire_sheet"
	KindChangeObjection = "change.objection"

	// Recovery and ownership (plan 4.9).
	KindRecoveryOffer    = "recovery.offer"
	KindRecoveryRegister = "recovery.register"
	KindRecoveryBind     = "recovery.bind"
	KindRecoveryWithdraw = "recovery.withdraw"
	KindRecoveryResolve  = "recovery.resolve"
	KindOwnershipResolve = "ownership.resolve"

	// Grants (plan 4.8). grant.reduce and grant.revoke already exist as
	// KindGrantReduce and KindGrantRevoke in credentials.go and are not
	// redefined here.
	KindGrantIssue       = "grant.issue"
	KindGrantUsageRollup = "grant.usage_rollup"

	// Set B (plan 6.4a).
	KindWorkspaceCreate     = "workspace.create"
	KindWorkspaceUpdate     = "workspace.update"
	KindWorkspaceDelete     = "workspace.delete"
	KindMemberInvite        = "member.invite"
	KindMemberUpdate        = "member.update"
	KindMemberRemove        = "member.remove"
	KindRoleCreate          = "role.create"
	KindRoleUpdate          = "role.update"
	KindRoleDelete          = "role.delete"
	KindRolePermissionSet   = "role_permission.set"
	KindRolePermissionDel   = "role_permission.remove"
	KindChannelCreate       = "channel.create"
	KindChannelUpdate       = "channel.update"
	KindChannelDelete       = "channel.delete"
	KindChannelRecipientSet = "channel_recipient.set"
	KindChannelRecipientDel = "channel_recipient.remove"
	KindChannelAgentSet     = "channel_agent.set"
	KindChannelAgentDel     = "channel_agent.remove"
	KindAgentProfileSet     = "agent_profile.set"
	KindAgentProfileDel     = "agent_profile.remove"

	// Agent host, policy, rollback and device settings.
	KindAgentHostSet        = "agent_host.set"
	KindPolicySet           = "policy.set"
	KindRollbackOrder       = "rollback.order"
	KindDeviceBackgroundSet = "device.background_mode_set"
	KindDeviceQuitPolicySet = "device.quit_policy_set"

	// Content keys (plan 4.9, authority-side content-key facts).
	KindContentKeyGenerationStart = "contentkey.generation_start"
	KindContentKeyPublish         = "contentkey.publish"
	KindContentKeyWrap            = "contentkey.wrap"

	// Guardians and minors.
	KindGuardianLink   = "guardian.link"
	KindGuardianUnlink = "guardian.unlink"
	KindMinorModeSet   = "minor.mode_set"
	KindMinorConvert   = "minor.convert"

	// Conversations.
	KindConversationOpen   = "conversation.open"
	KindConversationRewrap = "conversation.rewrap"

	// Import and node replacement.
	KindImportSetB  = "import.set_b"
	KindNodeReplace = "node.replace"

	// Annotations.
	KindAnnotationAdd = "annotation.add"
)
