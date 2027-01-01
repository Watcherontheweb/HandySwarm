//go:build !tsnet

package embedded

// RealDriverBuilt says whether this binary contains the tailnet library binding.
const RealDriverBuilt = false

// NewRealDriver is the default build's real driver: there is none. stateDir is the tailnet state directory.
func NewRealDriver(stateDir string) (Driver, error) { return nil, ErrNoEmbeddedNode }
