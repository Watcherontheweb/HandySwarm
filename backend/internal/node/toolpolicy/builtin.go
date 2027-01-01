// G5-26 (D127): the built-in tool set. Until a signed per-room table narrows
// it (Gate 6), every person's own turn and every agent member in a room it was
// added to may call the allowlisted read-only tools and nothing else.
package toolpolicy

// BuiltinTools returns a fresh map of the built-in tools: one entry per
// allowlisted tool, allowed, never a shell tool. head and tail also take a
// line count.
func BuiltinTools() map[string]ToolEntry {
	out := make(map[string]ToolEntry, len(allowlistedTools))
	for name := range allowlistedTools {
		schema := ToolSchema{Name: name}
		if name == "head" || name == "tail" {
			schema.Flags = []FlagSpec{{Name: "-n", Kind: FlagKindInt, Min: 1, Max: 100000, SingleUse: true}}
		}
		out[name] = ToolEntry{Spec: ToolSpec{Allowed: true}, Schema: schema}
	}
	return out
}
