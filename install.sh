#!/usr/bin/env bash
# Instalador de qwerty-posture: build/preflight, instalación con manifest y rollback.
# No ejecuta emerge/apt/sudo internamente; si falta permiso, explica y sale con 1.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRY_RUN=0
ROLLBACK=0
USER_MODE=0
PREFIX=""
SKIP_BUILD=0
BINARY=""
WAIT_EMERGE="${WAIT_EMERGE:-300}"
NO_CHECKS=0
VERSION="${VERSION:-}"

usage() {
  cat <<'EOF'
Uso: ./install.sh [flags]
  --dry-run             muestra plan y preflight sin escribir ni buildear
  --rollback            revierte según manifest (idempotente)
  --user                instala bajo ~/.local y units systemd --user
  --prefix <dir>        destino (default /usr/local o ~/.local con --user)
  --skip-build          no compila; usa build/qwerty-posture o --binary
  --binary <path>       binario ya compilado a instalar
  --wait-emerge <seg>   espera máxima si hay emerge activo (default 300)
  --no-checks           omite chequeos de recursos/emerge/go (sólo tests)
  -h, --help            esta ayuda
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --rollback) ROLLBACK=1 ;;
    --user) USER_MODE=1 ;;
    --prefix) shift; [ $# -gt 0 ] || { echo "install.sh: --prefix requiere valor" >&2; exit 1; }; PREFIX="$1" ;;
    --skip-build) SKIP_BUILD=1 ;;
    --binary) shift; [ $# -gt 0 ] || { echo "install.sh: --binary requiere valor" >&2; exit 1; }; BINARY="$1"; SKIP_BUILD=1 ;;
    --wait-emerge) shift; [ $# -gt 0 ] || { echo "install.sh: --wait-emerge requiere valor" >&2; exit 1; }; WAIT_EMERGE="$1" ;;
    --no-checks) NO_CHECKS=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: flag desconocido $1" >&2; usage >&2; exit 1 ;;
  esac
  shift
done

if [ "$USER_MODE" -eq 1 ]; then
  [ -n "$PREFIX" ] || PREFIX="$HOME/.local"
else
  [ -n "$PREFIX" ] || PREFIX="/usr/local"
fi
PREFIX="${PREFIX%/}"
MANIFEST="$PREFIX/share/qwerty-posture/install-manifest.tsv"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"

log() { printf '%s\n' "$*"; }
err() { printf 'install.sh: %s\n' "$*" >&2; }

# ---------------- rollback ----------------
do_rollback() {
  if [ ! -f "$MANIFEST" ]; then
    log "Rollback: nada para revertir (no hay manifest en $MANIFEST)."
    exit 0
  fi
  local -a files=() dirs=() svcs=()
  local line kind a b c
  while IFS=$'\t' read -r kind a b c; do
    [ -n "${kind:-}" ] || continue
    case "$kind" in
      systemctl_disable) svcs+=("$a"$'\t'"$b") ;;
      file) files+=("$a"$'\t'"$b"$'\t'"${c:-}") ;;
      dir) dirs+=("$a") ;;
    esac
  done < "$MANIFEST"

  if [ "${#svcs[@]}" -gt 0 ]; then
    for s in "${svcs[@]}"; do
      IFS=$'\t' read -r mode unit <<< "$s"
      if command -v systemctl >/dev/null 2>&1; then
        if [ "$mode" = "user" ]; then
          systemctl --user disable --now "$unit" >/dev/null 2>&1 || true
          systemctl --user daemon-reload >/dev/null 2>&1 || true
        else
          systemctl disable --now "$unit" >/dev/null 2>&1 || true
          systemctl daemon-reload >/dev/null 2>&1 || true
        fi
      fi
      log "Rollback: systemctl disable --now ($mode) $unit"
    done
  fi

  # Restaurar/eliminar archivos en orden inverso.
  local i
  for (( i=${#files[@]}-1; i>=0; i-- )); do
    local entry="${files[$i]}"
    local path action backup
    IFS=$'\t' read -r path action backup <<< "$entry"
    if [ "$action" = "replaced" ] && [ -n "$backup" ] && [ -f "$backup" ]; then
      mv -f "$backup" "$path"
      log "Rollback: restaurado $path"
    elif [ "$action" = "created" ]; then
      rm -f "$path"
      log "Rollback: borrado $path"
    fi
  done
  for (( i=${#dirs[@]}-1; i>=0; i-- )); do
    rmdir "${dirs[$i]}" 2>/dev/null || true
  done
  rm -f "$MANIFEST"
  rmdir "$(dirname "$MANIFEST")" 2>/dev/null || true
  log "Rollback completo. No se borran data dir/cache/baseline (borralos manualmente si querés)."
  exit 0
}

if [ "$ROLLBACK" -eq 1 ]; then
  do_rollback
fi

# ---------------- preflight ----------------
existing_parent() {
  local p="$1"
  while [ ! -e "$p" ] && [ "$p" != "/" ] && [ -n "$p" ]; do p="$(dirname "$p")"; done
  printf '%s' "$p"
}

check_disk_mb() {
  local path="$1" need_mb="$2" label="$3"
  local checkp; checkp="$(existing_parent "$path")"
  [ -n "$checkp" ] || checkp="/"
  local free_kb free_mb
  free_kb="$(df -Pk "$checkp" 2>/dev/null | awk 'NR==2 {print $4}')"
  [ -n "$free_kb" ] || { err "no pude consultar espacio libre en $checkp"; exit 1; }
  free_mb=$((free_kb / 1024))
  if [ "$free_mb" -lt "$need_mb" ]; then
    err "necesito ${need_mb} MiB libres para $label en $checkp, hay ${free_mb} MiB"
    exit 1
  fi
  log "Preflight: disco $label OK (${free_mb} MiB libres en $checkp)"
}

check_ram_mb() {
  local need_mb="$1"
  if [ ! -r /proc/meminfo ]; then
    log "Preflight: /proc/meminfo no legible; omito chequeo de RAM"
    return 0
  fi
  local avail_kb
  avail_kb="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
  if [ -z "$avail_kb" ]; then
    log "Preflight: MemAvailable ausente; omito chequeo de RAM"
    return 0
  fi
  local avail_mb=$((avail_kb / 1024))
  if [ "$avail_mb" -lt "$need_mb" ]; then
    err "necesito ${need_mb} MiB de RAM disponible, hay ${avail_mb} MiB (MemAvailable)"
    exit 1
  fi
  log "Preflight: RAM OK (${avail_mb} MiB disponibles)"
}

emerge_is_active() {
  local p c
  for p in /proc/[0-9]*/comm; do
    [ -r "$p" ] || continue
    c="$(cat "$p" 2>/dev/null || true)"
    case "$c" in emerge|ebuild|emerge-*) return 0 ;; esac
  done
  [ -e /var/lock/portage ] && return 0
  return 1
}

check_emerge() {
  if ! emerge_is_active; then
    log "Preflight: sin emerge/ebuild activo"
    return 0
  fi
  if [ "$WAIT_EMERGE" -le 0 ]; then
    err "emerge/portage activo y --wait-emerge=0; aborto"
    exit 1
  fi
  log "Preflight: emerge/portage activo; espero hasta ${WAIT_EMERGE}s (no mato procesos)"
  local waited=0
  while emerge_is_active; do
    if [ "$waited" -ge "$WAIT_EMERGE" ]; then
      err "emerge sigue activo tras ${WAIT_EMERGE}s; aborto"
      exit 1
    fi
    sleep 5
    waited=$((waited + 5))
  done
  log "Preflight: emerge terminó"
}

check_go() {
  command -v go >/dev/null 2>&1 || { err "go no está disponible; instalá Go >= 1.27 o usá --binary/--skip-build"; exit 1; }
  local raw ver major minor
  raw="$(go version 2>/dev/null || true)"
  ver="$(printf '%s' "$raw" | sed -n 's/.*go\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p')"
  [ -n "$ver" ] || { err "no pude parsear versión de Go: $raw"; exit 1; }
  major="$(printf '%s' "$ver" | awk '{print $1}')"
  minor="$(printf '%s' "$ver" | awk '{print $2}')"
  if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -lt 27 ]; }; then
    err "necesito Go >= 1.27 (tengo: $raw)"
    exit 1
  fi
  log "Preflight: Go OK ($raw)"
}

check_prefix_writable() {
  local parent; parent="$(existing_parent "$PREFIX")"
  if [ ! -w "$parent" ]; then
    err "destino $PREFIX no escribible (revisá permisos; no uso sudo interno)"
    exit 1
  fi
}

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  distro_id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-unknown}")"
  log "Preflight: distro detectada: $distro_id"
fi

if [ "$NO_CHECKS" -eq 0 ]; then
  check_ram_mb 512
  check_disk_mb "$SCRIPT_DIR" 1024 "repo"
  check_disk_mb "${TMPDIR:-/tmp}" 1024 "TMPDIR"
  if [ -n "${GOCACHE:-}" ]; then check_disk_mb "$GOCACHE" 1024 "GOCACHE"; fi
  check_disk_mb "$PREFIX" 100 "prefijo de instalación"
  check_emerge
  if [ "$SKIP_BUILD" -eq 0 ] || [ -n "$BINARY" ]; then :; fi
  if [ "$SKIP_BUILD" -eq 0 ]; then check_go; fi
fi

if [ "$SKIP_BUILD" -eq 0 ]; then
  if [ -z "$VERSION" ]; then
    VERSION="$(git -C "$SCRIPT_DIR" describe --tags --always --dirty 2>/dev/null || true)"
    [ -n "$VERSION" ] || VERSION="0.1.0"
  fi
  # limpiar caracteres raros para ldflags
  VERSION="$(printf '%s' "$VERSION" | tr -c 'A-Za-z0-9._+-' '_')"
  BUILD_BIN="$SCRIPT_DIR/build/qwerty-posture"
else
  if [ -n "$BINARY" ]; then
    BUILD_BIN="$BINARY"
  else
    BUILD_BIN="$SCRIPT_DIR/build/qwerty-posture"
  fi
  [ -x "$BUILD_BIN" ] || { err "binario no encontrado/ejecutable: $BUILD_BIN"; exit 1; }
fi

SYSCTL_PRESENT=0
if command -v systemctl >/dev/null 2>&1; then SYSCTL_PRESENT=1; fi
if [ "$USER_MODE" -eq 1 ]; then
  UNIT_DIR="$HOME/.config/systemd/user"
  UNIT_MODE="user"
  SYSCTL_CMD="systemctl --user"
else
  UNIT_DIR="/etc/systemd/system"
  UNIT_MODE="system"
  SYSCTL_CMD="systemctl"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  check_prefix_writable
  log "=== DRY-RUN: no se ejecuta build, ni escrituras, ni systemctl ==="
  if [ "$SKIP_BUILD" -eq 0 ]; then
    log "Build: (cd '$SCRIPT_DIR' && CGO_ENABLED=0 GOMAXPROCS=2 go build -p 2 -trimpath -ldflags '-s -w -X main.version=$VERSION' -o build/qwerty-posture ./cmd/qwerty-posture)"
    log "Verificar estático: $SCRIPT_DIR/scripts/verify-static.sh build/qwerty-posture"
  else
    log "Build: omitido; usaré $BUILD_BIN"
  fi
  log "Manifest: $MANIFEST"
  log "Instalar binario: $PREFIX/bin/qwerty-posture (0755)"
  if [ -e "$PREFIX/bin/qwerty-posture" ]; then
    log "Backup: $PREFIX/bin/qwerty-posture -> $PREFIX/bin/qwerty-posture.qwerty-posture.bak.$TIMESTAMP"
  else
    log "Archivo nuevo (created): $PREFIX/bin/qwerty-posture"
  fi
  if [ "$SYSCTL_PRESENT" -eq 1 ]; then
    log "Units systemd ($UNIT_MODE): $UNIT_DIR/qwerty-posture.service y qwerty-posture.timer"
    if [ "$UNIT_MODE" = "user" ]; then
      log "Comandos: systemctl --user daemon-reload; systemctl --user enable --now qwerty-posture.timer"
    else
      log "Comandos: systemctl daemon-reload; systemctl enable --now qwerty-posture.timer"
      if [ "$(id -u)" -ne 0 ]; then
        log "AVISO: instalar units de sistema requiere root (en dry-run no escribo)."
      fi
    fi
  else
    log "systemctl no disponible: no se instalarán units systemd"
  fi
  log "Rollback: ./install.sh --rollback ${USER_MODE:+--user }--prefix '$PREFIX'  (o sin --user si fue system)"
  log "No se toca: ~/.config/sway, dotfiles, paquetes, emerge/apt, data/cache/baseline."
  log "=== fin dry-run ==="
  exit 0
fi

# ---------------- build ----------------
if [ "$SKIP_BUILD" -eq 0 ]; then
  log "Compilando qwerty-posture $VERSION (CGO_ENABLED=0, GOPROXY sin cambios, -p 2)..."
  (cd "$SCRIPT_DIR" && CGO_ENABLED=0 GOMAXPROCS=2 go build -p 2 -trimpath -ldflags "-s -w -X main.version=$VERSION" -o build/qwerty-posture ./cmd/qwerty-posture)
  "$SCRIPT_DIR/scripts/verify-static.sh" "$BUILD_BIN"
fi
[ -x "$BUILD_BIN" ] || { err "binario de build inválido: $BUILD_BIN"; exit 1; }

# Permisos de destino antes de tocar nada.
if [ ! -w "$(existing_parent "$PREFIX")" ]; then
  err "sin permiso para escribir en $PREFIX (corré con permisos o usá --user/--prefix); no uso sudo interno"
  exit 1
fi
if [ "$SYSCTL_PRESENT" -eq 1 ] && [ "$UNIT_MODE" = "system" ] && [ "$(id -u)" -ne 0 ] && [ -d "$UNIT_DIR" ]; then
  err "para instalar units systemd en $UNIT_DIR necesito root (o usá --user)"
  exit 1
fi

# ---------------- manifest + backups ----------------
mkdir -p "$(dirname "$MANIFEST")"
: > "$MANIFEST"

ensure_dir() {
  local d="$1"
  if [ ! -d "$d" ]; then
    mkdir -p "$d"
    printf 'dir\t%s\n' "$d" >> "$MANIFEST"
  fi
}

install_file() {
  local src="$1" dst="$2" mode="$3"
  local action="created" backup=""
  if [ -e "$dst" ]; then
    backup="${dst}.qwerty-posture.bak.${TIMESTAMP}"
    cp -p "$dst" "$backup"
    action="replaced"
  fi
  install -m "$mode" "$src" "$dst"
  printf 'file\t%s\t%s\t%s\n' "$dst" "$action" "$backup" >> "$MANIFEST"
  if [ -n "$backup" ]; then
    log "Instalado $dst (backup en $backup)"
  else
    log "Instalado $dst"
  fi
}

ensure_dir "$PREFIX/bin"
install_file "$BUILD_BIN" "$PREFIX/bin/qwerty-posture" 0755
ensure_dir "$PREFIX/share/qwerty-posture"

if [ "$SYSCTL_PRESENT" -eq 1 ]; then
  target_user="${SUDO_USER:-${USER:-$(id -un)}}"
  if [ "$USER_MODE" -eq 1 ]; then target_user="$(id -un)"; fi
  target_home="$(getent passwd "$target_user" 2>/dev/null | cut -d: -f6 || true)"
  [ -n "$target_home" ] || target_home="$HOME"
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  sed -e "s|/home/__USER__|${target_home}|g" \
      -e "s|__USER__|${target_user}|g" \
      -e "s|/usr/local/bin/qwerty-posture|${PREFIX}/bin/qwerty-posture|g" \
      "$SCRIPT_DIR/deploy/systemd/qwerty-posture.service" > "$tmpdir/qwerty-posture.service"
  sed -e "s|__USER__|${target_user}|g" \
      "$SCRIPT_DIR/deploy/systemd/qwerty-posture.timer" > "$tmpdir/qwerty-posture.timer"
  ensure_dir "$UNIT_DIR"
  install_file "$tmpdir/qwerty-posture.service" "$UNIT_DIR/qwerty-posture.service" 0644
  install_file "$tmpdir/qwerty-posture.timer" "$UNIT_DIR/qwerty-posture.timer" 0644
  printf 'systemctl_disable\t%s\tqwerty-posture.timer\t\n' "$UNIT_MODE" >> "$MANIFEST"
  if [ "$USER_MODE" -eq 1 ]; then
    systemctl --user daemon-reload
    systemctl --user enable --now qwerty-posture.timer
  else
    systemctl daemon-reload
    systemctl enable --now qwerty-posture.timer
  fi
  log "Units systemd instaladas y timer habilitado ($UNIT_MODE)"
fi

log "Instalación completa."
log "Probar: $PREFIX/bin/qwerty-posture check --no-network --no-notify"
log "Rollback: ./install.sh --rollback --prefix '$PREFIX'${USER_MODE:+ --user}"
log "No se ejecutó emerge/apt/systemctl fuera de las units; no se tocaron dotfiles ni data/cache."
