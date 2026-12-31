package probe

import (
	"context"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

const (
	StatusOK               = "ok"
	StatusSkipped          = "skipped"
	StatusTimeout          = "timeout"
	StatusPermissionDenied = "permission_denied"
	StatusError            = "error"
)

// Ctx reúne las dependencias inyectables de los probes de fase 1.
type Ctx struct {
	Context       context.Context
	FS            env.FS
	Home          string
	Clock         env.Clock
	Runner        guard.Runner
	Root          string
	Distro        env.Distro
	EmergeActive  bool
	EqueryTimeout time.Duration
}

func NewCtx(e *env.Env, runner guard.Runner, emerge bool, equeryTimeout time.Duration) *Ctx {
	if equeryTimeout <= 0 {
		equeryTimeout = 30 * time.Second
	}
	return &Ctx{
		Context:       context.Background(),
		FS:            e.FS,
		Home:          e.Home,
		Clock:         e.Clock,
		Runner:        runner,
		Root:          e.Root,
		Distro:        e.Distro.Distro(),
		EmergeActive:  emerge,
		EqueryTimeout: equeryTimeout,
	}
}

// CheckResult es el snapshot de un check de fase 1 + su cobertura.
type CheckResult struct {
	Check    string
	Items    []model.Item
	Status   string
	Note     string
	Warnings []string
	Skipped  []model.Skipped
	Direct   []model.Finding
}

func NewResult(check string) CheckResult {
	return CheckResult{
		Check:    check,
		Items:    []model.Item{},
		Status:   StatusOK,
		Warnings: []string{},
		Skipped:  []model.Skipped{},
		Direct:   []model.Finding{},
	}
}

func (r *CheckResult) AddWarning(msg string) {
	r.Warnings = append(r.Warnings, msg)
}

func (r *CheckResult) AddSkipped(reason, path, note string) {
	r.Skipped = append(r.Skipped, model.Skipped{
		Probe:  r.Check,
		Reason: reason,
		Path:   path,
		Note:   note,
	})
}

// Probe func signature shared by phase 1 checks.
type Probe func(*Ctx) CheckResult
