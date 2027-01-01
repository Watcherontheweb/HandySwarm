package sheet

// WordList returns a copy of the 2048-word list the sheet words are drawn from, in index order. The signing page
// needs it to read and write sheet words in the browser.
func WordList() []string { return append([]string(nil), wordList...) }
