package frontman

// ClassifyPrompt returns the router's existing coding, research or reasoning
// category for a prompt, or "" when none of them applies.
func ClassifyPrompt(prompt string) string {
	return classifyHeavyCategory(prompt, DefaultMinHeavyChars)
}
