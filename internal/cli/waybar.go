package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/env"
)

const waybarMaxAge = 48 * time.Hour

func runWaybar(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("waybar", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "override data dir")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	e, err := env.New(env.Options{DataDir: *dataDir})
	if err != nil {
		fmt.Fprintf(stderr, "qwerty-posture: error de inicialización: %v\n", err)
		return 1
	}
	path := filepath.Join(e.DataDir, "waybar.json")
	emitStale := func() int {
		out := map[string]any{
			"text":    "posture ?",
			"tooltip": "Sin reporte reciente; correr `qwerty-posture check`",
			"class":   "stale",
			"alt":     "qwerty-posture",
		}
		b, _ := json.Marshal(out)
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	emitError := func() int {
		out := map[string]any{
			"text":    "posture ?",
			"tooltip": "waybar.json inválido; correr `qwerty-posture check`",
			"class":   "error",
			"alt":     "qwerty-posture",
		}
		b, _ := json.Marshal(out)
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	st, err := os.Stat(path)
	if err != nil {
		return emitStale()
	}
	if time.Since(st.ModTime()) > waybarMaxAge {
		return emitStale()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return emitStale()
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return emitError()
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return emitError()
	}
	fmt.Fprintln(stdout, string(b))
	return 0
}
