package swarmdecomp

import (
	"context"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/remotejob"
)

// RemoteJobDispatcherAdapter connects a cross-machine remotejob.Dispatcher
// into JobRunner as a UnitDispatcher.
type RemoteJobDispatcherAdapter struct {
	Inner           remotejob.Dispatcher
	CallerPrincipal string
	CallerRole      string
}

// Submit translates a UnitDispatchRequest into a remotejob.Unit and runs it
// on a placed paired machine (or local fallback).
func (a *RemoteJobDispatcherAdapter) Submit(ctx context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
	if a == nil || a.Inner == nil {
		return UnitDispatchResult{}, errors.New("remotejob dispatcher is nil")
	}
	model := req.Worker.Model
	if model == "" {
		model = req.Worker.ID
	}
	u := remotejob.Unit{
		JobID:               req.DispatchID,
		Attempt:             req.Attempt,
		Role:                string(req.Role),
		Prompt:              req.Prompt,
		SystemPrompt:        req.SystemPrompt,
		RequiredModel:       model,
		RequiredModelFamily: req.RequiredModelFamily,
		ExcludeModelFamily:  req.ExcludeModelFamily,
		PassCondition:       req.PassCondition,
		Limits: remotejob.Limits{
			MaxTokens:      req.Limits.MaxTokens,
			MaxWallSeconds: req.Limits.MaxWallSeconds,
			MaxBytes:       req.Limits.MaxBytes,
		},
		DisableThinking: req.DisableThinking,
		ResponseSchema:  req.ResponseSchema,
		CallerPrincipal: a.CallerPrincipal,
		CallerRole:      a.CallerRole,
	}
	res, err := a.Inner.RunPlaced(ctx, u)
	if err != nil {
		return UnitDispatchResult{}, err
	}
	if res.Status != remotejob.StatusSucceeded {
		if res.Error != "" {
			return UnitDispatchResult{}, fmt.Errorf("remote unit %s: %s", res.Status, res.Error)
		}
		return UnitDispatchResult{}, fmt.Errorf("remote unit ended with status %s", res.Status)
	}
	return UnitDispatchResult{
		DispatchID:       res.JobID,
		Content:          res.Output,
		FinishReason:     res.Evidence.FinishReason,
		PromptTokens:     res.Evidence.PromptTokens,
		CompletionTokens: res.Evidence.CompletionTokens,
		DurationMS:       res.Evidence.DurationMS,
		MachineID:        res.MachineID,
		MachineLabel:     res.MachineLabel,
		Model:            res.Model,
		ModelFamily:      res.ModelFamily,
	}, nil
}

// Cancel cancels a placed remote job by dispatch ID.
func (a *RemoteJobDispatcherAdapter) Cancel(ctx context.Context, dispatchID string) error {
	if a == nil || a.Inner == nil {
		return nil
	}
	_, err := a.Inner.Cancel(ctx, dispatchID)
	return err
}
