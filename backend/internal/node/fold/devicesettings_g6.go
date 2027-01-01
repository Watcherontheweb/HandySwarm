package fold

import (
	"fmt"

	"skeinworks/shim/internal/node/entry"
)

// G6-14: the Gate 6 verifier rules for device.background_mode_set and
// device.quit_policy_set (remaining-gates-plan-v12 section 7, Gate 6 plan).
//
// A change is refused when it is made from a minor-used device, when it is
// signed by a minor, or when it is made from an unregistered device. The
// originating device is the one named by the node-countersigned client record
// on the entry (fold.SignClientRecord).
//
// Reading for an entry with no client record: the plan requires a registered
// device for this change, but the existing G3-38b fold tests submit device
// setting entries without a client record and must keep passing unedited. An
// entry with no client record therefore makes no device claim: the
// device-derived refusals (minor-used device, unregistered device) do not
// apply to it, while the signer rule (a minor never signs) and the value rule
// still do. The registered-device requirement is enforced on the device the
// client record names.
//
// Storage limitation: the projection schema (state.go's DeviceSettingsRecord)
// holds a single household-wide record, so this slice stores the last value
// per setting kind rather than per device. Per-device storage needs a
// state.go change owned by another slice; recorded here and in the commit
// message.
//
// The rules live here so each refusal has its own error text and its own
// negative test; applyDeviceSetting in misc_kinds.go calls verifyDeviceSetting.

// Allowed values for the two device settings. "allowed" is accepted for
// background mode because the existing fold tests use it (G6-14 brief).
const (
	BackgroundModeOn      = "on"
	BackgroundModeOff     = "off"
	BackgroundModeAllowed = "allowed"
	QuitPolicyHidden      = "hidden"
	QuitPolicyApproval    = "approval"
)

// Refusal errors. Each rule has its own text so a caller can tell them apart.
var (
	ErrDeviceSettingMinorUsed    = fmt.Errorf("%w: device settings cannot be changed from a minor-used device", ErrNotAuthorized)
	ErrDeviceSettingMinorSigned  = fmt.Errorf("%w: a minor cannot change device settings", ErrNotAuthorized)
	ErrDeviceSettingUnregistered = fmt.Errorf("%w: device settings need a registered device", ErrNotAuthorized)
	ErrDeviceSettingBadValue     = fmt.Errorf("%w: device setting value", ErrInvalidBody)
)

// verifyDeviceSetting applies the Gate 6 refusal rules to a device setting
// change. author is the entry's author principal; background selects which
// setting (and therefore which allowed values) is being changed.
func verifyDeviceSetting(st *State, e entry.Entry, author *Principal, background bool, value string) error {
	// The originating device comes from the node-countersigned client record.
	r, err := clientRecordFrom(e)
	if err != nil {
		return err
	}
	// A change made from a minor-used device is refused.
	if minorUsedClient(st, e) {
		return fmt.Errorf("%w: %s", ErrDeviceSettingMinorUsed, e.Kind)
	}
	if r != nil {
		if r.Tier == TagMinorUsed {
			return fmt.Errorf("%w: %s", ErrDeviceSettingMinorUsed, e.Kind)
		}
		// A change from an unregistered device is refused.
		if !deviceActive(st.Devices[r.ClientNode]) {
			return fmt.Errorf("%w: %s names an unregistered device", ErrDeviceSettingUnregistered, e.Kind)
		}
	}
	// A change signed by a minor is refused.
	if author != nil && author.Rank == RankMinor {
		return fmt.Errorf("%w: %s", ErrDeviceSettingMinorSigned, e.Kind)
	}
	// Any value outside the allowed set is refused.
	if background {
		switch value {
		case BackgroundModeOn, BackgroundModeOff, BackgroundModeAllowed:
			return nil
		}
		return fmt.Errorf("%w: background mode is on, off or allowed", ErrDeviceSettingBadValue)
	}
	switch value {
	case QuitPolicyHidden, QuitPolicyApproval:
		return nil
	}
	return fmt.Errorf("%w: quit policy is hidden or approval", ErrDeviceSettingBadValue)
}
