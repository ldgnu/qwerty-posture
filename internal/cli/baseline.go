package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/baseline"
	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/probe"
	"github.com/ldgnu/qwerty-posture/internal/report"
)

func runBaseline(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	root := fs.String("root", "/", "root alternativo")
	dataDir := fs.String("data-dir", "", "override data dir")
	quiet := fs.Bool("quiet", false, "sin salida humana")
	noNice := fs.Bool("no-nice", false, "no baja prioridad")
	force := fs.Bool("force", false, "sobrescribe baseline incompatible")
	equeryTimeout := fs.Duration("equery-timeout", 30*time.Second, "timeout equery check")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if *equeryTimeout <= 0 || *equeryTimeout > guard.MaxEqueryTimeout {
		fmt.Fprintf(stderr, "qwerty-posture: --equery-timeout debe estar entre 1ms y %s\n", guard.MaxEqueryTimeout)
		return 1
	}
	if !*noNice {
		_ = guard.SetNice19()
	}
	e, err := env.New(env.Options{Root: *root, DataDir: *dataDir})
	if err != nil {
		fmt.Fprintf(stderr, "qwerty-posture: error de inicialización: %v\n", err)
		return 1
	}
	release, locked, lockErr := report.TryLock(filepath.Join(e.DataDir, "lock"))
	if lockErr != nil {
		fmt.Fprintf(stderr, "qwerty-posture: no pude tomar lock: %v\n", lockErr)
		return 1
	}
	if !locked {
		fmt.Fprintln(stderr, "qwerty-posture: otra instancia en curso; salgo sin escribir")
		return 0
	}
	defer release()

	baselinePath := filepath.Join(e.DataDir, "baseline.json")
	var old *model.Baseline
	oldRaw, readErr := os.ReadFile(baselinePath)
	exists := readErr == nil
	if exists {
		old, err = baseline.Load(baselinePath)
		if errors.Is(err, baseline.ErrIncompatible) {
			if !*force {
				fmt.Fprintf(stderr, "qwerty-posture: baseline existente incompatible; usá --force para reescribirlo\n")
				return 1
			}
			old = nil
		} else if err != nil {
			if !*force {
				fmt.Fprintf(stderr, "qwerty-posture: baseline existente inválido (%v); usá --force para reescribirlo\n", err)
				return 1
			}
			old = nil
		}
	}

	warnings := []string{}
	addWarn := func(ws ...string) {
		for _, w := range ws {
			if w != "" {
				warnings = append(warnings, w)
			}
		}
	}
	if exists && old != nil {
		if err := baseline.WriteAtomic(baselinePath+".bak", oldRaw, 0o600); err != nil {
			addWarn("no pude guardar baseline.json.bak: " + err.Error())
		}
	}

	runner := guard.NewProcRunner()
	emergeActive, _ := guard.EmergeActive(e.FS.Join("/proc"), e.FS.Join("/var/lock/portage"))
	pctx := probe.NewCtx(e, runner, emergeActive, *equeryTimeout)
	pctx.Context = context.Background()
	results := probe.RunAll(context.Background(), pctx)

	items := []model.Item{}
	for _, r := range results {
		addWarn(r.Warnings...)
		if r.Status == probe.StatusOK {
			items = append(items, r.Items...)
		} else {
			if old != nil {
				preserved := 0
				for _, it := range old.Items {
					if it.Check == r.Check {
						items = append(items, it)
						preserved++
					}
				}
				addWarn(fmt.Sprintf("%s: estado %s; preservo %d items del baseline anterior", r.Check, r.Status, preserved))
			} else {
				addWarn(fmt.Sprintf("%s: estado %s; sin baseline previo para preservar", r.Check, r.Status))
			}
		}
	}
	nb := &model.Baseline{
		SchemaVersion: model.SchemaVersion,
		Hostname:      e.Hostname,
		Distro:        e.DistroID(),
		CreatedAt:     e.Clock.Now().Format(time.RFC3339),
		Items:         items,
	}
	if err := baseline.Save(baselinePath, nb); err != nil {
		fmt.Fprintf(stderr, "qwerty-posture: no pude guardar baseline: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		fmt.Fprintf(stderr, "qwerty-posture: aviso: %s\n", w)
	}
	if !*quiet {
		fmt.Fprintf(stdout, "Baseline guardado en %s (%d items).\n", baselinePath, len(nb.Items))
	}
	return 0
}
