#!/bin/bash
# Test local de install.sh: --dry-run no escribe nada y --rollback restaura/idempotente.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
prefix="$tmp/prefix"
mkdir -p "$tmp/bin"
# systemctl fake para asegurar que dry-run no lo llama
cat > "$tmp/bin/systemctl" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE_SYSTEMCTL_LOG"
exit 0
EOF
chmod +x "$tmp/bin/systemctl"

echo "== dry-run =="
out="$(PATH="$tmp/bin:$PATH" FAKE_SYSTEMCTL_LOG="$tmp/systemctl.log" "$REPO/install.sh" --dry-run --prefix "$prefix" --no-checks)"
printf '%s\n' "$out" | grep -q "DRY-RUN"
printf '%s\n' "$out" | grep -q "Rollback:"
if [ -e "$prefix" ]; then
  echo "FALLO: dry-run creó $prefix" >&2
  exit 1
fi
if [ -e "$tmp/systemctl.log" ]; then
  echo "FALLO: dry-run llamó a systemctl" >&2
  exit 1
fi
echo "dry-run OK"

echo "== rollback =="
mkdir -p "$prefix/bin" "$prefix/share/qwerty-posture"
printf 'nuevo\n' > "$prefix/bin/qwerty-posture"
printf 'viejo\n' > "$prefix/bin/qwerty-posture.qwerty-posture.bak.20260101-000000"
cat > "$prefix/share/qwerty-posture/install-manifest.tsv" <<EOF
file	$prefix/bin/qwerty-posture	replaced	$prefix/bin/qwerty-posture.qwerty-posture.bak.20260101-000000
file	$prefix/bin/otro-creado	created	
EOF
printf 'creado\n' > "$prefix/bin/otro-creado"
"$REPO/install.sh" --rollback --prefix "$prefix" >/dev/null
[ "$(cat "$prefix/bin/qwerty-posture")" = "viejo" ] || { echo "FALLO: no restauró backup" >&2; exit 1; }
[ ! -e "$prefix/bin/otro-creado" ] || { echo "FALLO: no borró archivo creado" >&2; exit 1; }
[ ! -e "$prefix/share/qwerty-posture/install-manifest.tsv" ] || { echo "FALLO: manifest quedó" >&2; exit 1; }
# idempotente
"$REPO/install.sh" --rollback --prefix "$prefix" >/dev/null
echo "rollback OK"
