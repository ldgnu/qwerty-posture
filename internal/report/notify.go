package report

import (
	"context"
	"fmt"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

type Notifier interface {
	Notify(ctx context.Context, urgency, title, body string) error
}

type RunnerNotifier struct {
	Runner  guard.Runner
	Timeout time.Duration
}

func (n *RunnerNotifier) Notify(ctx context.Context, urgency, title, body string) error {
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	res, err := guard.RunWithTimeout(ctx, n.Runner, timeout, "notify-send", "-u", urgency, "-a", model.ToolName, title, body)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("notify-send exit %d", res.ExitCode)
	}
	return nil
}

// NotifyIfNeeded aplica dedupe, chequeo de sesión gráfica y --no-notify.
func NotifyIfNeeded(ctx context.Context, notifier Notifier, runner guard.Runner, cacheDir, hostname string, findings []model.Finding, graphical, noNotify bool, now time.Time) bool {
	if noNotify || !graphical || notifier == nil || runner == nil {
		return false
	}
	if _, err := runner.LookPath("notify-send"); err != nil {
		return false
	}
	statePath := NotifyStatePath(cacheDir)
	st := LoadNotifyState(statePath)
	newFP := NewFingerprints(st, findings)
	if len(newFP) == 0 {
		return false
	}
	urgency := "normal"
	alertCount := 0
	firstTitle := ""
	firstSubject := ""
	for _, f := range findings {
		if !model.IsAlert(f.Severity) {
			continue
		}
		alertCount++
		if model.SeverityRank(f.Severity) >= model.SeverityRank("high") {
			urgency = "critical"
		}
		if firstTitle == "" {
			firstTitle = f.Title
			firstSubject = f.Subject
		}
	}
	title := fmt.Sprintf("qwerty-posture: %d hallazgo(s)", alertCount)
	body := firstTitle
	if firstSubject != "" {
		body = fmt.Sprintf("%s: %s", firstTitle, firstSubject)
	}
	if err := notifier.Notify(ctx, urgency, title, body); err != nil {
		// Los errores de notify-send se ignoran (no bloquean el reporte).
		return false
	}
	st = UpdateNotifyState(st, hostname, newFP, now)
	_ = SaveNotifyState(statePath, st)
	return true
}
