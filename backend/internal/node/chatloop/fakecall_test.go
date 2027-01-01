package chatloop

import "testing"

func TestLooksLikeWrittenToolCall(t *testing.T) {
	yes := []string{
		"<tool_call>{\"name\":\"read_file\"}</tool_call>",
		"[list_dir {\"path\": \".\"}]\nThe contents of the folder are",
		"<List the files in your folder>\n<Listed files: notes.txt>",
		"Sure.\nlist_dir(path=\".\")",
		"{\"name\": \"write_file\", \"arguments\": {\"path\": \"a\"}}",
	}
	no := []string{
		"The secret word is marigold.",
		"I can read files for you if you turn tools on.",
		"Use the list_dir tool to list folders.",
	}
	for _, s := range yes {
		if !looksLikeWrittenToolCall(s) {
			t.Errorf("missed: %q", s)
		}
	}
	for _, s := range no {
		if looksLikeWrittenToolCall(s) {
			t.Errorf("false positive: %q", s)
		}
	}
}
