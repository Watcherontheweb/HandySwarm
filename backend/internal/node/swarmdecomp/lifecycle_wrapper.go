package swarmdecomp

// ModelLaunchWrapper turns validated engine arguments into a sandboxed command.
// The returned cleanup function releases the private connection after exit.
type ModelLaunchWrapper func(args []string, settings ModelRuntimeSettings, log func() string) (command []string, cleanup func(), err error)
