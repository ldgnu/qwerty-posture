#!/bin/sh
set -eu
bin="${1:-build/qwerty-posture}"
if [ ! -x "$bin" ]; then
  echo "verify-static: no existe o no es ejecutable: $bin" >&2
  exit 1
fi
if command -v file >/dev/null 2>&1; then
  out=$(file "$bin")
  echo "$out"
  case "$out" in
    *"statically linked"*|*"static-pie linked"*) ;;
    *) echo "verify-static: el binario no parece estático" >&2; exit 1 ;;
  esac
fi
if command -v ldd >/dev/null 2>&1; then
  if ldd "$bin" 2>&1 | grep -q '=>'; then
    echo "verify-static: ldd muestra dependencias dinámicas" >&2
    exit 1
  fi
fi
echo "verify-static: OK ($bin)"
