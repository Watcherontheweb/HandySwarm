package setupclone

import (
	"sort"
	"strings"

	"skeinworks/shim/internal/botpreset"
)

func samplingFields(s *botpreset.Sampling) map[string]**float64 {
	return map[string]**float64{
		"top_p": &s.TopP, "top_k": &s.TopK, "min_p": &s.MinP,
		"frequency_penalty": &s.FrequencyPenalty, "presence_penalty": &s.PresencePenalty,
		"repeat_penalty": &s.RepeatPenalty, "max_tokens": &s.MaxTokens,
	}
}

var samplingAliases = map[string]string{
	"topp": "top_p", "toppsampling": "top_p",
	"topk": "top_k", "topksampling": "top_k",
	"minp": "min_p", "minpsampling": "min_p",
	"frequencypenalty": "frequency_penalty", "freqpen": "frequency_penalty",
	"presencepenalty": "presence_penalty", "prespen": "presence_penalty",
	"repeatpenalty": "repeat_penalty", "repetitionpenalty": "repeat_penalty", "reppen": "repeat_penalty",
	"maxtokens": "max_tokens", "openaimaxtokens": "max_tokens", "maxpredictedtokens": "max_tokens", "numpredict": "max_tokens",
}

func readSampling(m map[string]any) *botpreset.Sampling {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := &botpreset.Sampling{}
	found := false
	for _, k := range keys {
		short := strings.ToLower(k)
		if i := strings.LastIndex(short, "."); i >= 0 {
			short = short[i+1:]
		}
		short = strings.NewReplacer("_", "", "-", "").Replace(short)
		name, ok := samplingAliases[short]
		if !ok {
			continue
		}
		v, ok := m[k].(float64)
		if !ok {
			if obj, isObj := m[k].(map[string]any); isObj {
				if checked, has := obj["checked"].(bool); has && !checked {
					continue
				}
				v, ok = obj["value"].(float64)
			}
		}
		if !ok {
			continue
		}
		one := &botpreset.Sampling{}
		value := v
		*samplingFields(one)[name] = &value
		if _, valid := botpreset.Values(nil, one)[name]; !valid {
			continue
		}
		*samplingFields(s)[name] = &value
		found = true
	}
	if !found {
		return nil
	}
	return s
}
