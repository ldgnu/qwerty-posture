package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

var Version = "0.1.0"

func Run(args []string) int {
	return RunIO(args, os.Stdout, os.Stderr)
}

func RunIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runCheck(nil, stdout, stderr)
	}
	switch args[0] {
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "baseline":
		return runBaseline(args[1:], stdout, stderr)
	case "waybar":
		return runWaybar(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		if strings.HasPrefix(args[0], "-") {
			return runCheck(args, stdout, stderr)
		}
		fmt.Fprintf(stderr, "qwerty-posture: subcomando desconocido %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `qwerty-posture %s — chequeo de postura al arranque (read-only)

Uso:
  qwerty-posture [check] [flags]     corre fases 1→2→3 (default)
  qwerty-posture baseline [flags]    crea/actualiza baseline de fase 1
  qwerty-posture waybar [flags]      imprime waybar.json en una línea
  qwerty-posture help                esta ayuda

Flags principales de check:
  --json                imprime el Report JSON por stdout (avisos por stderr)
  --no-network          no hace requests HTTP; usa la cache
  --no-notify           no llama a notify-send
  --root <dir>          root alternativo para tests/forense
  --data-dir <dir>      override de XDG_DATA_HOME/qwerty-posture
  --cache-dir <dir>     override de XDG_CACHE_HOME/qwerty-posture
  --phase-timeout <dur> presupuesto por fase (default 45s; 0 = sin límite)
  --equery-timeout <d>  timeout de equery check (default 30s, máx 120s)
  --no-baseline         omite diff contra baseline (diagnóstico)
  --quiet               sin salida humana por stdout
  --no-nice             no baja prioridad del proceso
`, Version)
}

func parseFlags(fs *flag.FlagSet, args []string, stderr io.Writer) (int, bool) {
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 1, false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "qwerty-posture: argumento inesperado %q\n", fs.Arg(0))
		return 1, false
	}
	return 0, true
}
