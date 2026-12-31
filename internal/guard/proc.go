package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Result es el resultado acotado de un comando externo.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	TimedOut bool
}

// Runner es la única interfaz de ejecución de binarios externos.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (Result, error)
	LookPath(name string) (string, error)
}

// Allowlist es el catálogo cerrado de ejecutables que el binario puede invocar.
var Allowlist = map[string]bool{
	"equery":       true,
	"glsa-check":   true,
	"debsecan":     true,
	"apt":          true,
	"last":         true,
	"lastb":        true,
	"ionice":       true,
	"notify-send":  true,
	"vulnfox":      true,
}

func IsAllowed(name string) bool {
	return Allowlist[filepath.Base(name)]
}

// ProcRunner ejecuta comandos sin shell, con LC_ALL=C, proceso en su propio
// grupo y kill del grupo al vencer el contexto. Opcionalmente antepone ionice.
type ProcRunner struct {
	// UseIonice antepone `ionice -c 3` si el binario está disponible.
	UseIonice bool
	// MaxOutputBytes limita stdout/stderr por comando (0 = sin límite explícito).
	MaxOutputBytes int
}

func NewProcRunner() *ProcRunner {
	return &ProcRunner{UseIonice: true}
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.max > 0 {
		remaining := l.max - l.buf.Len()
		if remaining <= 0 {
			return len(p), nil
		}
		if len(p) > remaining {
			l.buf.Write(p[:remaining])
			return len(p), nil
		}
	}
	return l.buf.Write(p)
}

func (r *ProcRunner) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

func (r *ProcRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	base := filepath.Base(name)
	if !IsAllowed(base) {
		return Result{ExitCode: -1}, fmt.Errorf("ejecutable no permitido: %s", base)
	}

	runName := name
	runArgs := append([]string(nil), args...)
	if r.UseIonice && base != "ionice" {
		if p, err := exec.LookPath("ionice"); err == nil {
			runName = p
			runArgs = append([]string{"-c", "3", name}, args...)
		}
	}

	cmd := exec.CommandContext(ctx, runName, runArgs...)
	env := os.Environ()
	filtered := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "LC_ALL=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	filtered = append(filtered, "LC_ALL=C")
	cmd.Env = filtered

	stdout := &limitedBuffer{max: r.MaxOutputBytes}
	stderr := &limitedBuffer{max: r.MaxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Kill del process group completo.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}

	err := cmd.Run()
	res := Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes()}
	if ctx.Err() != nil {
		res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		res.ExitCode = -1
		if res.TimedOut {
			return res, context.DeadlineExceeded
		}
		return res, ctx.Err()
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		res.ExitCode = -1
		return res, err
	}
	res.ExitCode = 0
	return res, nil
}

// RunWithTimeout ejecuta con timeout propio y devuelve el resultado.
func RunWithTimeout(ctx context.Context, runner Runner, timeout time.Duration, name string, args ...string) (Result, error) {
	if timeout <= 0 {
		return runner.Run(ctx, name, args...)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := runner.Run(cctx, name, args...)
	if res.TimedOut || errors.Is(err, context.DeadlineExceeded) {
		res.TimedOut = true
		if err == nil {
			err = context.DeadlineExceeded
		}
	}
	return res, err
}
