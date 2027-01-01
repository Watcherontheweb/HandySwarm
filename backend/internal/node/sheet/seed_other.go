//go:build !linux

package sheet

// lockMemory does nothing outside Linux: the seed array is not locked and the
// process stays dumpable. Locked() reports false.
func (s *Seed) lockMemory() {}
