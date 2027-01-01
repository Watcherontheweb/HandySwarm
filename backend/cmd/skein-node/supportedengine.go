package main

func supportedRunEngine(engine string) bool {
	switch engine {
	case "llama.cpp", "ollama", "lmstudio", "vllm":
		return true
	}
	return false
}
