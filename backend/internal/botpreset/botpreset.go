// Package botpreset holds generation settings saved with a bot.
package botpreset

import (
	"encoding/json"
	"math"
)

// Sampling contains optional sampling settings imported from another app.
// Every field is a pointer so that an explicit zero is preserved.
type Sampling struct {
	TopP             *float64 `json:"top_p,omitempty"`
	TopK             *float64 `json:"top_k,omitempty"`
	MinP             *float64 `json:"min_p,omitempty"`
	FrequencyPenalty *float64 `json:"frequency_penalty,omitempty"`
	PresencePenalty  *float64 `json:"presence_penalty,omitempty"`
	RepeatPenalty    *float64 `json:"repeat_penalty,omitempty"`
	MaxTokens        *float64 `json:"max_tokens,omitempty"`
}

// Clone returns an independent copy.
func (s *Sampling) Clone() *Sampling {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

// Merge returns a copy of base overridden by the values in over.
func Merge(base, over *Sampling) *Sampling {
	if base == nil {
		return over.Clone()
	}
	c := base.Clone()
	if over == nil {
		return c
	}
	pairs := [][2]**float64{
		{&c.TopP, &over.TopP}, {&c.TopK, &over.TopK}, {&c.MinP, &over.MinP},
		{&c.FrequencyPenalty, &over.FrequencyPenalty}, {&c.PresencePenalty, &over.PresencePenalty},
		{&c.RepeatPenalty, &over.RepeatPenalty}, {&c.MaxTokens, &over.MaxTokens},
	}
	for _, p := range pairs {
		if *p[1] != nil {
			*p[0] = *p[1]
		}
	}
	return c
}

func valid(v *float64, lo, hi float64) bool {
	return v != nil && !math.IsNaN(*v) && !math.IsInf(*v, 0) && *v >= lo && *v <= hi
}

// Values returns only recognized, valid generation settings.
func Values(temp *float64, s *Sampling) map[string]any {
	out := map[string]any{}
	if temp != nil && !math.IsNaN(*temp) && !math.IsInf(*temp, 0) && *temp >= 0 {
		out["temperature"] = *temp
	}
	if s == nil {
		return out
	}
	if valid(s.TopP, 0, 1) {
		out["top_p"] = *s.TopP
	}
	if valid(s.TopK, 0, 100000) {
		out["top_k"] = int(*s.TopK)
	}
	if valid(s.MinP, 0, 1) {
		out["min_p"] = *s.MinP
	}
	if valid(s.FrequencyPenalty, -2, 2) {
		out["frequency_penalty"] = *s.FrequencyPenalty
	}
	if valid(s.PresencePenalty, -2, 2) {
		out["presence_penalty"] = *s.PresencePenalty
	}
	if valid(s.RepeatPenalty, 0, 10) && *s.RepeatPenalty > 0 {
		out["repeat_penalty"] = *s.RepeatPenalty
	}
	if valid(s.MaxTokens, 1, 1000000) {
		out["max_tokens"] = int(*s.MaxTokens)
	}
	return out
}

// Apply adds saved settings to an encoded chat completion request.
func Apply(body []byte, temp *float64, s *Sampling) ([]byte, error) {
	values := Values(temp, s)
	if len(values) == 0 {
		return body, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, err
	}
	for k, v := range values {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		obj[k] = b
	}
	return json.Marshal(obj)
}
