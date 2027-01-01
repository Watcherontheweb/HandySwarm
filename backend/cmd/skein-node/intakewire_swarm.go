package main

// Prompt intake for swarm jobs: runs before the job splitter plans the job.

import (
	"context"
	"time"

	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/workers"
)

var intakeProc *nodeProc

func wireSwarmIntake(p *nodeProc) { intakeProc = p }

type swarmIntakeInfo struct {
	Ran       bool              `json:"ran"`
	Reason    string            `json:"reason"`
	Original  string            `json:"original"`
	Brief     *intake.Brief     `json:"brief,omitempty"`
	BriefText string            `json:"brief_text,omitempty"`
	Questions []intake.Question `json:"questions,omitempty"`
	Answers   []intake.Answer   `json:"answers,omitempty"`
	Defaults  bool              `json:"used_defaults,omitempty"`
	Note      string            `json:"note,omitempty"`
	Model     string            `json:"model,omitempty"`
	LatencyMS int64             `json:"latency_ms"`
	Fallback  bool              `json:"fallback,omitempty"`
}

// swarmIntakePrepare rewrites a swarm job's objective through intake.
// answers, when given, are the person's answers to earlier questions.
func swarmIntakePrepare(ctx context.Context, objective string, answers []intake.Answer, raw bool) (objectiveOut, contract, original string, info swarmIntakeInfo) {
	clean, rawPrefix := intake.StripRaw(objective)
	raw = raw || rawPrefix
	info = swarmIntakeInfo{Original: clean}
	run, why := intake.ShouldRun(intake.ModeAuto, clean, raw, true)
	info.Reason = why
	if !run || intakeProc == nil {
		return clean, "", "", info
	}
	info.Ran = true
	start := time.Now()
	defer func() { info.LatencyMS = time.Since(start).Milliseconds() }()
	m, _, ok := server.ChooseIntakeModelAuto(intakeModelsFor(intakeProc)(ctx))
	var d intake.Decision
	if !ok {
		d = intake.Decision{Fallback: true, Error: "no idle model"}
	} else {
		info.Model = m.Model
		call := (&server.Server{}).IntakeModelFuncFor(m)
		d = intake.Run(ctx, call, clean, nil)
		if !d.Fallback && d.Result != nil {
			res := d.Result
			if len(answers) == 0 && !res.Clear && len(res.Questions) > 0 {
				// A swarm job starts without a chat to ask in: use the recommended choices and say so.
				info.Questions = res.Questions
				answers = intake.DefaultAnswers(res.Questions)
				info.Defaults = true
				info.Note = "Some details were unclear, so the recommended choices were used. Edit and resend to change them."
			}
			if len(answers) > 0 {
				info.Answers = answers
				d2 := intake.Run(ctx, call, clean, answers)
				if !d2.Fallback && d2.Result != nil {
					res = d2.Result
				}
			}
			brief := res.Brief
			info.Brief = &brief
			info.BriefText = intake.RenderBrief(clean, brief, answers)
			info.BriefText = fitBriefToWorkers(ctx, info.BriefText)
			return info.BriefText, intake.ContractLine(brief), clean, info
		}
	}
	info.Fallback = true
	info.Note = "Could not rewrite this request, so it was sent as written."
	return clean, "", "", info
}

// fitBriefToWorkers trims a brief that would eat more than a quarter of the
// smallest worker's real context budget.
func fitBriefToWorkers(ctx context.Context, text string) string {
	if intakeProc == nil || intakeProc.remoteJobs == nil {
		return text
	}
	smallest := 0
	for _, c := range intakeProc.remoteJobs.liveCandidates(ctx) {
		b := workers.SplitterBudgetForWorker(c.Label, c.ContextTokens, c.OutputReservation)
		avail := b.Window - b.OutputReservation
		if avail > 0 && (smallest == 0 || avail < smallest) {
			smallest = avail
		}
	}
	if smallest <= 0 {
		return text
	}
	limitChars := smallest / 4 * 4 // about 4 characters per token
	if r := []rune(text); limitChars > 0 && len(r) > limitChars {
		return string(r[:limitChars])
	}
	return text
}
