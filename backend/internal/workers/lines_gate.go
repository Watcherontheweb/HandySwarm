package workers

import (
	"context"
	"sync"
	"time"
)

var modelLineGates = struct {
	sync.Mutex
	active     map[string]int
	restarting map[string]bool
}{active: map[string]int{}, restarting: map[string]bool{}}

// EnterModelLine waits while a server restarts and marks a request as active.
func EnterModelLine(ctx context.Context, ep EngineEndpoint) (func(), error) {
	key := CanonicalEndpoint(ep)
	for {
		if err := ctx.Err(); err != nil {
			return func() {}, err
		}
		modelLineGates.Lock()
		if !modelLineGates.restarting[key] {
			modelLineGates.active[key]++
			modelLineGates.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					modelLineGates.Lock()
					modelLineGates.active[key]--
					if modelLineGates.active[key] <= 0 {
						delete(modelLineGates.active, key)
					}
					modelLineGates.Unlock()
				})
			}, nil
		}
		modelLineGates.Unlock()
		select {
		case <-ctx.Done():
			return func() {}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// BeginModelLineRestart blocks new requests only if no request is active.
func BeginModelLineRestart(ep EngineEndpoint) (func(), bool) {
	key := CanonicalEndpoint(ep)
	modelLineGates.Lock()
	if modelLineGates.active[key] > 0 || modelLineGates.restarting[key] {
		modelLineGates.Unlock()
		return func() {}, false
	}
	modelLineGates.restarting[key] = true
	modelLineGates.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			modelLineGates.Lock()
			delete(modelLineGates.restarting, key)
			modelLineGates.Unlock()
		})
	}, true
}

func ModelLineRestarting(ep EngineEndpoint) bool {
	key := CanonicalEndpoint(ep)
	modelLineGates.Lock()
	defer modelLineGates.Unlock()
	return modelLineGates.restarting[key]
}

func modelLinesActive(ep EngineEndpoint) bool {
	key := CanonicalEndpoint(ep)
	modelLineGates.Lock()
	defer modelLineGates.Unlock()
	return modelLineGates.active[key] > 0
}
