package contentcrypto

import "errors"

// Padding (plan 4.9): bodies are padded to 1 KiB steps, and wrap slots to the next bucket of 4, 8, 16 or 32.

const (
	// BodyStep is the body padding step.
	BodyStep = 1024
	// MaxSlots is the largest slot bucket.
	MaxSlots = 32

	padMarker = 0x80
)

var (
	// ErrPadding: the body is not a padded body.
	ErrPadding = errors.New("contentcrypto: body padding is not valid")
	// ErrTooManySlots: more recipients than the largest bucket (32).
	ErrTooManySlots = errors.New("contentcrypto: more wrap slots than the largest bucket")
	// ErrNoSlots: a slot count below one.
	ErrNoSlots = errors.New("contentcrypto: no wrap slots")
)

// PadBody pads body to the next multiple of BodyStep with a 0x80 marker followed by zeros (ISO/IEC 7816-4). Every
// body gets at least the marker byte, so a body that is already a whole number of steps grows by one step.
func PadBody(body []byte) []byte {
	out := make([]byte, (len(body)/BodyStep+1)*BodyStep)
	copy(out, body)
	out[len(body)] = padMarker
	return out
}

// UnpadBody removes the padding PadBody added. The marker must be in the last step and be followed by zeros only.
func UnpadBody(padded []byte) ([]byte, error) {
	n := len(padded)
	if n == 0 || n%BodyStep != 0 {
		return nil, ErrPadding
	}
	i := n - 1
	for i >= n-BodyStep && padded[i] == 0 {
		i--
	}
	if i < n-BodyStep || padded[i] != padMarker {
		return nil, ErrPadding
	}
	return padded[:i:i], nil
}

// PadSlots returns the number of wrap slots for n recipients: the next bucket of 4, 8, 16 or 32. More than 32 is
// refused (G3-40 flag 2).
func PadSlots(n int) (int, error) {
	if n < 1 {
		return 0, ErrNoSlots
	}
	for _, b := range []int{4, 8, 16, MaxSlots} {
		if n <= b {
			return b, nil
		}
	}
	return 0, ErrTooManySlots
}
