# Plan: `qwerty-posture` — chequeo de postura al arranque

- **Repo**: `ldgnu/qwerty-posture` (issue #1, P2, personal, no crítico)
- **Hosts**: `endymion` (Gentoo/OpenRC, sway, ~936 paquetes) y `hellfish` (Debian 13, systemd)
- **Fecha**: 2026-12-31
- **Lenguaje**: Go 1.27, `CGO_ENABLED=0`, binario único estático, **solo stdlib** (`go.mod` sin `require`).
- **Regla de oro**: read-only de la máquina. No instala, no actualiza, no corre `emerge --sync`, no corre `apt update`, no escribe fuera de `XDG_DATA_HOME`/`XDG_CACHE_HOME` y del `notify-send` opcional.


---

## 1. Decisiones de diseño

1. **3 fases estrictamente ordenadas y separadas**: `1) intrusión → 2) vulnerabilidades → 3) plan de actualización`. El reporte conserva ese orden y la fase 1 no hace red.
2. **La fase 1 no depende de herramientas externas para lo esencial**: hashes propios con `crypto/sha256` + diff contra baseline. `equery check` y `last/lastb` son complementos; si faltan o fallan, se degrada con cobertura explícita.
3. **Baseline explícito y aceptado por el humano**: `baseline` crea/reemplaza la foto; `check` nunca actualiza el baseline. Alertar solo por **novedad** (item nuevo/cambiado/removido respecto del baseline), con dedupe de notificaciones por fingerprint.
4. **Sin falsos positivos por versión de kernel**: KEV/EPSS se usan para priorizar CVE que salen de fuentes locales (GLSA, debsecan, paquetes de kernel de la distro). KEV lista CVEs de "Linux Kernel" sin rangos de versión; no se inventa un match kernel↔CVE sin fuente local. Se reporta como contexto y se cruza cuando debsecan/GLSA da el CVE.
5. **Cero dependencias externas**: HTTP con `net/http`, gzip/CSV/JSON con stdlib, filesystem, `crypto/sha256`. Nada de `golang.org/x/sys`; para nice se usa `syscall.Setpriority`, para ionice se invoca `ionice -c 3` sólo si está instalado.
6. **Fase 3 solo sugiere**: muestra paquetes pendientes y comandos (`emerge`/`apt`) pero el binario nunca los ejecuta. Tampoco ejecuta `emerge` en modo simulación dentro del scanner (evita tocar el repo de portage).
7. **Degradación limpia y visible**: cada check devuelve `ok | skipped | timeout | permission_denied | error`; el reporte tiene `coverage` y `warnings`. Sin baseline, sin `debsecan`, sin red, sin permisos → el check sigue, exit 0 si no hay hallazgos, con avisos.
8. **Tests sin depender del host**: probes con `Root` configurable (`--root`, default `/`) + `Runner` inyectable + fixtures de archivos y `fakebin` en `PATH`. Ningún test unitario ejecuta binarios reales; los de integración usan directorios temporales y fixtures.

---

## 2. Estructura del repo y paquetes Go

### 2.1 Árbol a crear

```
qwerty-posture/
├── go.mod                              # module github.com/ldgnu/qwerty-posture; go 1.27; sin require
├── go.sum                              # vacío/no existe (sin deps)
├── Makefile                            # build/test/vet con GOMAXPROCS=2, -p 2, CGO_ENABLED=0
├── README.md                          # uso, salidas, hooks, dry-run y rollback, limitaciones
├── cmd/
│   └── qwerty-posture/
│       └── main.go                     # bootstrap: parse flags, setpriority, corre cli.Run, exit code
├── internal/
│   ├── cli/
│   │   ├── cli.go                      # subcomandos baseline|check|waybar, flags, help
│   │   ├── check.go                    # orquestación fases 1→2→3 + guardrails + reporte
│   │   ├── baseline.go                 # crea/actualiza baseline atómico
│   │   └── waybar.go                   # lee waybar.json/latest.json, salida de una línea
│   ├── model/
│   │   └── model.go                    # Baseline, Item, Finding, Report, Phase, Coverage, Waybar
│   ├── env/
│   │   ├── env.go                      # Root, Home, XDG dirs, hostname, kernel, distro, clock
│   │   ├── osrelease.go                # parser /etc/os-release (ID, VERSION_ID, VERSION_CODENAME)
│   │   └── fs.go                       # RootFS: rootJoin seguro, ReadFile/ReadDir/Stat/Readlink
│   ├── guard/
│   │   ├── guard.go                    # Merge() de defaults + flags
│   │   ├── resources.go                # disco (statfs) y RAM (MemAvailable) con umbrales
│   │   ├── emerge.go                   # detección de emerge/ebuild/portage por /proc y locks
│   │   ├── proc.go                     # exec.CommandContext sin shell, timeout, env LC_ALL=C, kill pgrp
│   │   └── nice.go                     # syscall.Setpriority(19) + ionice opcional
│   ├── probe/
│   │   ├── probe.go                    # interfaces FS/Runner/Clock y ProbeResult
│   │   ├── files.go                    # archivos genéricos + TextFileProbe (hash por archivo y por línea)
│   │   ├── authorized_keys.go          # authorized_keys por usuario
│   │   ├── cron.go                     # cron del sistema y de usuarios
│   │   ├── locald.go                   # /etc/local.d (Gentoo/OpenRC)
│   │   ├── sway.go                     # config sway + includes + líneas exec
│   │   ├── sudoers.go                  # /etc/sudoers y sudoers.d
│   │   ├── ldpreload.go                # /etc/ld.so.preload
│   │   ├── users.go                    # /etc/passwd: usuarios con shell
│   │   ├── modules.go                  # /proc/modules
│   │   ├── systemd.go                  # unidades/timers systemd (hellfish)
│   │   ├── logins.go                   # last/lastb parser + heurística de rareza
│   │   └── equery.go                   # equery list/check (Gentoo)
│   ├── baseline/
│   │   ├── baseline.go                 # load/save atómico, schema version, orden estable
│   │   └── diff.go                     # diff por check/key; added/removed/modified; fingerprints
│   ├── vuln/
│   │   ├── vuln.go                     # orquestación fase 2 y tipos CVE/paquete
│   │   ├── glsa.go                     # glsa-check -t affected / -d
│   │   ├── debsecan.go                 # debsecan cacheado + fallback
│   │   ├── apt.go                      # apt list --upgradable (read-only) parser
│   │   ├── kernel.go                   # kernel + contexto KEV + cruce con CVE locales
│   │   ├── prioritize.go               # KEV/EPSS → severidad/orden
│   │   └── vulnfox.go                  # adaptador opcional (VULNFOX_KEY), no bloqueante
│   ├── feeds/
│   │   ├── cache.go                    # TTL, meta, escritura atómica, staleness
│   │   ├── kev.go                      # CISA KEV JSON
│   │   ├── epss.go                     # EPSS CSV.GZ (stream, filtrado por set de CVEs)
│   │   └── http.go                     # GET con timeout/ETag/If-Modified-Since/límite de tamaño
│   ├── plan/
│   │   └── update.go                   # fase 3: plan emerge / apt, sin ejecutar
│   ├── report/
│   │   ├── report.go                   # armado del Report y Summary
│   │   ├── write.go                    # latest.json/md, waybar.json, reports/, locks, 0600
│   │   ├── markdown.go                 # render MD con fases en orden
│   │   ├── notify.go                   # notify-send si hay sesión gráfica
│   │   └── state.go                    # dedupe de notificaciones/estado de fingerprints
│   └── testutil/
│       └── testutil.go                 # helpers de fixtures, fake runner, reloj fijo, golden
├── testdata/
│   ├── fixtures/
│   │   ├── endymion/                   # rootfs fixture Gentoo
│   │   ├── hellfish/                   # rootfs fixture Debian 13
│   │   ├── drift/                      # copia para tests de cambio
│   │   └── feeds/                      # KEV JSON, EPSS CSV.GZ mínimos, respuestas corruptas
│   ├── fakebin/                        # scripts stub: equery, glsa-check, debsecan, apt, last, lastb, notify-send, ionice
│   └── golden/                         # report.json/report.md/waybar.json esperados
├── deploy/
│   ├── systemd/
│   │   ├── qwerty-posture.service      # oneshot, hardening, User=__USER__
│   │   └── qwerty-posture.timer        # OnBootSec=2min, OnUnitActiveSec=1d, Persistent=true
│   └── sway/
│       └── posture-exec.conf.example   # línea `exec` para dotfiles-endymion
├── scripts/
│   └── verify-static.sh                # chequea CGO_ENABLED=0 / binario estático (file/ldd opcional)
├── install.sh                          # --dry-run, --rollback, --user, --prefix, preflight, manifest
└── .hermes/plans/2026-12-31-qwerty-posture.md
```

### 2.2 Responsabilidades por paquete

- `cmd/qwerty-posture`: `main` mínimo. `syscall.Setpriority` (nice 19) salvo `--no-nice`; delega a `cli.Run(os.Args[1:])`; traduce resultado a exit 0/1.
- `internal/cli`: parsing de flags con `flag.FlagSet` por subcomando, sin frameworks; lock de instancia (`flock` sobre `dataDir/lock`), orden de fases, escritura de reporte, notificación.
- `internal/env`: abstrae `Root`, `HOME`, XDG, `Clock` y `Runner`; único lugar que sabe de paths absolutos del sistema (`rootJoin(root, "/etc/passwd")`).
- `internal/guard`: todo lo transversal a recursos/tiempos/prioridad; no depende de probes.
- `internal/probe`: checks de fase 1. Cada probe devuelve `[]model.Item` (snapshot actual) + metadatos de cobertura; no alerta por sí mismo, el diff decide.
- `internal/baseline`: persistencia y diff; `baseline` ordena items por `(check, key)` para JSON determinista.
- `internal/vuln` + `internal/feeds`: fase 2; fuentes locales primero, feeds cacheados para priorizar.
- `internal/plan`: fase 3, arma estructura de plan y comandos sugeridos; no ejecuta nada.
- `internal/report`: contrato JSON/MD/waybar, escritura atómica y permisos; notificación y dedupe.
- `internal/testutil`: no se usa desde producción.

### 2.3 Reglas de código

- Sin `sh -c`; `exec.CommandContext(ctx, bin, args...)` con args fijos y `LC_ALL=C`, `PATH` heredado, `SysProcAttr.Setpgid=true` + kill del grupo al vencer timeout.
- Todo path de sistema pasa por `env.Root.Join("/etc/...")`; con `Root="/"` devuelve el path real; con `--root /tmp/fixture` devuelve `fixture/etc/...` (útil para tests).
- Nada de leer archivos de secretos: no se abren claves privadas (`*.pem`, `*.key`, `id_*`); de `authorized_keys` sólo se hashea cada línea (clave pública), sin guardar contenido.
- Outputs nunca incluyen contenido sensible: baseline guarda hashes/modo/tamaño; findings muestran path, tipo de cambio, números de línea y prefijos de hash; para diff de texto sólo se muestra la línea agregada/cambiada **redactada a 80 chars** y nunca de archivos marcados sensibles (`sudoers` puede mostrarse porque es config de privilegios; `cron` se muestra redactado a 80 chars).

---

## 3. CLI, flags, salidas y exit codes

### 3.1 Subcomandos

| Subcomando | Descripción |
|---|---|
| `qwerty-posture check` (default si no hay subcomando) | Corre fases 1→2→3, escribe reportes, notifica. |
| `qwerty-posture baseline` | Crea/actualiza baseline de fase 1 (`baseline.json`) de forma atómica. Requiere ejecución explícita. |
| `qwerty-posture waybar` | Lee `waybar.json` y lo imprime en una línea para waybar; no escanea ni hace red. |

### 3.2 Flags de `check`

| Flag | Default | Uso |
|---|---|---|
| `--json` | false | Imprime el Report JSON por stdout (logs/avisos por stderr). Además escribe archivos. |
| `--no-network` | false | No hace ninguna request HTTP (feeds y debsecan usan cache; si no hay cache degrada con aviso). |
| `--no-notify` | false | No llama a `notify-send` (útil en systemd/hellfish y tests). |
| `--root <dir>` | `/` | Root alternativo para tests/forense offline; no cambia los paths de salida. |
| `--data-dir <dir>` | XDG | Override de `XDG_DATA_HOME/qwerty-posture`. |
| `--cache-dir <dir>` | XDG | Override de `XDG_CACHE_HOME/qwerty-posture`. |
| `--phase-timeout <dur>` | ver §4 | Presupuesto por fase; `0` = sin límite (sólo debug). |
| `--equery-timeout <dur>` | `30s` | Timeout de `equery check`; configurable hasta `120s`. |
| `--no-nice` | false | No baja prioridad (tests; nunca en producción). |
| `--no-baseline` | false | Omite diff de baseline (diagnóstico); no recomendado. |
| `--quiet` | false | Sin salida humana por stdout (igual escribe archivos/log). |

`baseline` acepta `--root`, `--data-dir`, `--quiet`, `--no-nice`, `--no-baseline` no aplica.

### 3.3 Rutas de salida

Data dir efectivo: `${XDG_DATA_HOME:-$HOME/.local/share}/qwerty-posture` (o `--data-dir`).
Cache dir efectivo: `${XDG_CACHE_HOME:-$HOME/.cache}/qwerty-posture` (o `--cache-dir`).

```
<dataDir>/                              # 0700
├── baseline.json                       # 0600; sólo hashes/metadatos
├── latest.json                         # 0600; reporte completo última corrida
├── latest.md                           # 0600; resumen humano
├── waybar.json                         # 0644 (lo lee el usuario/waybar); JSON de una línea
├── reports/
│   └── <hostname>/<YYYYMMDD-HHMMSS>.json  # 0600; historial (retener últimos 30, poda best-effort)
└── lock                                # flock
<cacheDir>/                             # 0700
├── kev.json / kev.meta.json
├── epss.csv.gz / epss.meta.json
├── debsecan-<suite>.txt / debsecan-<suite>.meta.json
├── notify-state.json                   # fingerprints ya notificados
└── feed.lock                           # lock de refresh
```

Escritura siempre `temp en mismo dir + fsync + rename atómico`; si falla a mitad no se pisa el archivo anterior. Reportes/JSON con `0600`; `waybar.json` `0644` para que el módulo lo lea.

### 3.4 Exit codes

| Código | Significado |
|---|---|
| `0` | Sin hallazgos (puede haber warnings/coverage incompleta/plan de updates). |
| `1` | Hay al menos un hallazgo de fase 1 o fase 2, **o** error fatal (no se pudo escribir reporte / fallo de inicialización). El reporte distingue `status: "error"`. |

`baseline`: 0 si guardó; 1 si error. `waybar`: 0 siempre que pueda emitir JSON (incluso si no hay reporte).

### 3.5 Reglas de "novedad"

- **Fase 1**: hay finding solo si el snapshot actual difiere del baseline en un item (added/removed/modified). Si no hay baseline: warning `sin baseline` + `coverage` con estado `no_baseline`; no se alerta (se sugiere `qwerty-posture baseline`). Excepción: `ld.so.preload` no vacío se reporta siempre como info/high directo (es indicador de riesgo objetivo).
- **Notificaciones**: se guarda en `notify-state.json` el set de fingerprints notificados; sólo se llama `notify-send` si hay fingerprints nuevos (intersección vacía) y hay sesión gráfica (`DISPLAY` o `WAYLAND_DISPLAY` no vacíos y `notify-send` en PATH). El reporte siempre lista todos los findings actuales.
- **Fase 2**: fingerprint `phase2:<cve-o-gl?:pkg>`; el estado para dedupe de notificación es por fingerprint. `check` sigue devolviendo exit 1 mientras existan hallazgos abiertos (aunque ya estén notificados).

---

## 4. Modelo de datos (contratos JSON)

### 4.1 `Baseline` (`baseline.json`)

Schema versionado; determinista (items ordenados por `check`, `key`).

```json
{
  "schema_version": 1,
  "hostname": "endymion",
  "distro": "gentoo",
  "created_at": "2026-12-31T09:00:00-03:00",
  "items": [
    {
      "check": "files.authorized_keys",
      "key": "/home/ldgnu/.ssh/authorized_keys#sha256:1f2e...",
      "hash": "sha256:...",
      "meta": {"path": "/home/ldgnu/.ssh/authorized_keys", "mode": "0600", "size": "742"}
    },
    {
      "check": "files.sudoers",
      "key": "/etc/sudoers",
      "hash": "sha256:...",
      "line_hashes": ["sha256:aaa...", "sha256:bbb..."],
      "meta": {"mode": "0440", "size": "1843"}
    },
    {
      "check": "system.users",
      "key": "user:ldgnu",
      "hash": "sha256:...",
      "meta": {"uid": "1000", "gid": "1000", "shell": "/bin/zsh", "home": "/home/ldgnu"}
    }
  ]
}
```

Campos de `Item`:

| Campo | Tipo | Nota |
|---|---|---|
| `check` | string | ID del check (`files.cron`, `gentoo.equery`, etc.). |
| `key` | string | Identidad estable: path, `path#sha256:<linea>`, `user:<name>`, `unit:<name>`, `mod:<name>`, `eq:<path>`, `login:<user>@<host>`. |
| `hash` | string | `sha256:` del contenido normalizado; para listas, del conjunto ordenado. |
| `line_hashes` | []string (opt) | Hashes de líneas normalizadas para archivos de texto; permite diff por línea sin guardar contenido. |
| `meta` | map[string]string | `mode`, `size`, `uid`, `shell`, `state`, `reason`; **no** guardar mtime (evita ruido) salvo en checks donde el mtime es señal (equery `incorrect mtime` va en `hash`/`reason`). |

- `hash` de archivo = `sha256(bytes)`; el modo se compara por `meta.mode` (cambio de permisos = finding). Para scripts ejecutables, el bit `+x` queda en `mode`.
- Archivos ausentes no generan item (salvo que estén en baseline: su desaparición es finding).
- Baseline incompatible (`schema_version` desconocido) → warning, se ignora (no se pisa) y los checks de archivos reportan snapshot sin diff; `baseline` sobreescribe con confirmación `--force` (o falla si no se pasa `--force`).

### 4.2 `Finding` (hallazgo)

```json
{
  "id": "p1.files.sudoers.modified:/etc/sudoers",
  "phase": 1,
  "category": "intrusion",
  "severity": "high",
  "title": "sudoers modificado desde el baseline",
  "subject": "/etc/sudoers",
  "detail": "El hash de /etc/sudoers cambió respecto del baseline (modo 0440).",
  "evidence": {"check": "files.sudoers", "change": "modified", "added_lines": 1, "removed_lines": 0, "line_preview": "ldgnu ALL=(ALL) NOPASSWD:ALL"},
  "fingerprint": "sha256:...",
  "recommendation": "Revisar el cambio; si es esperado correr `qwerty-posture baseline`.",
  "created_at": "2026-12-31T09:02:11-03:00"
}
```

| Campo | Tipo | Nota |
|---|---|---|
| `id` | string | Legible y único en el reporte (`p<fase>.<check>.<cambio>:<subject>`). |
| `phase` | 1/2/3 | Fase de origen. |
| `category` | `intrusion`/`vulnerability`/`update`/`resource`/`coverage` | |
| `severity` | `critical`/`high`/`medium`/`low`/`info` | Tabla por check en §6 y §7. |
| `subject` | string | path, paquete, CVE, GLSA, usuario, módulo, unidad. |
| `evidence` | map[string]any | Datos acotados (sin contenido sensible); para CVE: `kev`, `epss`, `percentile`, `packages`, `glsa`. |
| `fingerprint` | string | `sha256` estable para dedupe: `check+subject+change+hash` (sin timestamp). |
| `recommendation` | string | Acción sugerida (no ejecutada). |

### 4.3 `Report` (`latest.json` y `reports/...json`)

```json
{
  "schema_version": 1,
  "tool": {"name": "qwerty-posture", "version": "0.1.0"},
  "host": {"hostname": "endymion", "distro": "gentoo", "distro_version": "2.17", "kernel": "6.12.7-gentoo", "graphical": true},
  "started_at": "2026-12-31T09:02:00-03:00",
  "finished_at": "2026-12-31T09:02:18-03:00",
  "duration_ms": 18000,
  "status": "findings",
  "exit_code": 1,
  "phase_order": ["intrusion", "vulnerabilities", "update_plan"],
  "phases": [
    {
      "id": 1, "name": "intrusion", "status": "ok",
      "duration_ms": 12400, "findings_count": 1,
      "checks": [
        {"id": "files.sudoers", "status": "ok", "items": 1, "note": ""},
        {"id": "gentoo.equery", "status": "timeout", "items": 0, "note": "timeout 30s"}
      ],
      "warnings": []
    },
    {"id": 2, "name": "vulnerabilities", "status": "degraded", "duration_ms": 5100, "findings_count": 2, "checks": [], "warnings": ["feeds: usando cache de hace 52h"]},
    {"id": 3, "name": "update_plan", "status": "ok", "duration_ms": 500, "findings_count": 0, "checks": [], "warnings": []}
  ],
  "findings": [],
  "phase2": {
    "glsa": {"status": "ok", "affected": [], "source": "glsa-check"},
    "debsecan": {"status": "skipped", "reason": "not_gentoo"},
    "kernel": {"release": "6.12.7-gentoo", "local_source": "glsa", "cves": [], "kev_kernel_entries": 3},
    "feeds": {
      "kev": {"source": "cache", "age_hours": 5.2, "stale": false, "fetched_at": "..."},
      "epss": {"source": "cache", "age_hours": 5.2, "stale": false, "fetched_at": "..."}
    },
    "intel": {"CVE-2024-0001": {"kev": true, "kev_date_added": "2024-02-01", "ransomware": false, "epss": 0.91, "percentile": 0.99}}
  },
  "update_plan": {
    "manager": "emerge",
    "suggested_commands": ["sudo emerge --sync", "sudo emerge --update --deep --newuse @world"],
    "packages": [{"name": "www-client/firefox", "current": "128.1", "available": "128.2", "security": true}],
    "glsa_commands": ["sudo glsa-check --fix <id>"],
    "reboot_required": false,
    "note": "Sugerencia: qwerty-posture no ejecuta ninguno de estos comandos."
  },
  "warnings": [],
  "coverage": {
    "root": "/", "privileged": false,
    "skipped": [{"probe": "files.sudoers", "reason": "permission_denied", "path": "/etc/sudoers"}]
  },
  "summary": {
    "critical": 0, "high": 1, "medium": 2, "low": 0, "info": 0,
    "phase1_findings": 1, "phase2_findings": 2, "phase3_items": 12,
    "warnings": 1, "degraded": true
  },
  "waybar": {"text": "posture !1", "tooltip": "endymion · 2026-12-31 09:02\nF1 novedades: 1\nF2 vulns: 2 (KEV 0)\nF3 updates: 12\nwarning: equery timeout", "class": "critical"},
  "files": {"json": ".../latest.json", "markdown": ".../latest.md", "waybar": ".../waybar.json"}
}
```

- `status`: `ok` (sin findings ni degradación), `findings`, `degraded` (sin findings pero hubo skip/warning/offline), `error` (fallo fatal).
- `exit_code` puede ser 0 o 1; `error` fatal => 1.
- `phase_order` fijo y `phases` en ese orden; los tests verifican que `phases[0].id == 1`.
- `Summary` se calcula de `findings` + plan; `waybar` se repite en `waybar.json`.

---

## 5. Guardrails de recursos y plazos

### 5.1 Antes de compilar o instalar (`install.sh` / `Makefile`)

| Chequeo | Umbral | Implementación |
|---|---|---|
| Disco libre para build | ≥ 1 GiB libre en `TMPDIR`, `GOCACHE`, repo | `statfs` sobre esos paths; aborta con mensaje claro (`necesito X MiB, hay Y`). En `--dry-run` sólo informa y no aborta si es warning? **Aborta igual** si no alcanza, también en dry-run para que se vea. |
| RAM disponible | ≥ 512 MiB `MemAvailable` en `/proc/meminfo` | parseo de `/proc/meminfo`; aborta si no alcanza. |
| Disco para instalar binario | ≥ 100 MiB libre en `--prefix` | statfs; aborta. |
| `emerge` en curso | no debe estar corriendo | scan `/proc/*/comm` buscando `emerge`, `ebuild`; `/var/lock/portage` si existe; si está corriendo, mensaje y espera hasta `--wait-emerge` (default 300s, sleep 5s) o aborta si `--wait-emerge=0`. Nunca mata procesos. |
| `go` disponible y versión | Go ≥ 1.27 | `go version` parseo; aborta. |
| Build | `CGO_ENABLED=0`, `GOMAXPROCS=2`, `-p 2`, `-trimpath -ldflags "-s -w"` | `Makefile` e `install.sh`; `go build` estático; `scripts/verify-static.sh` verifica con `file`/`ldd` si están. |

### 5.2 Escáner (`check`)

- Al arrancar: `syscall.Setpriority(PRIO_PROCESS, 0, 19)` (nice 19) salvo `--no-nice`.
- Comandos hijos: `ionice -c 3` (best-effort, si existe) y heredan nice 19; `LC_ALL=C`; `context.WithTimeout` por comando; kill del process group al vencer (`Setpgid`).
- Timeouts por defecto:

| Fase / comando | Timeout |
|---|---|
| Fase 1 total | 45s (budget); `--phase-timeout` lo pisa |
| Fase 2 total | 45s |
| Fase 3 total | 10s |
| `equery list` | 10s |
| `equery check` | 30s default, configurable up to 120s (`--equery-timeout`) |
| `glsa-check -t` / `glsa-check -d <id>` | 20s / 5s por GLSA (máx 20 GLSAs) |
| `debsecan` | 45s (sólo si se refresca; cache en `--no-network`) |
| `apt list --upgradable` | 15s |
| `last` / `lastb` | 5s cada uno |
| HTTP feed | 15s connect/total |
| `notify-send` | 3s, en background/lanzado sin bloquear |

- `--phase-timeout` vencido: la fase se marca `status: "timeout"` y se agrega warning; se sigue con la próxima fase (no se cuelga el arranque).
- **Detección de emerge en el scanner**: si hay emerge activo, se omite `equery check` (y `equery list` si hace falta) y se agrega warning `emerge en curso: chequeo de paquetes diferido`; no espera. Los checks de archivos/hashes sí corren (son livianos).
- **Nunca un proceso pesado a la vez**: los comandos externos corren secuencialmente; no se ejecutan en paralelo con otros comandos (el hashing de archivos es liviano y secuencial).
- **Lista blanca de ejecutables** (único lugar que invoca binarios): `equery`, `glsa-check`, `debsecan`, `apt`, `last`, `lastb`, `ionice`, `notify-send`, y opcionalmente `vulnfox` (si `VULNFOX_KEY`). Prohibido en el código: `emerge`, `apt-get`, `aptitude`, `systemctl`, `sh`, `bash`, `sudo`. Tests de auditoría verifican que no aparezcan en `internal/` fuera de comentarios/README.

---

## 6. Fase 1 — "¿Me metieron?" (catálogo de checks)

Todos los probes son read-only, reciben `env.Root` y devuelven `[]Item`. En caso de `EACCES`/`ENOENT` devuelven cobertura con estado y `warnings`, nunca panic. Un path ausente no es finding; un path que estaba en baseline y desaparece **sí** (salvo whitelist definida en cada check).

### 6.1 Catálogo

| # | Check ID | Qué mira (paths por defecto) | Implementación | Item / clave | Sev. novedad | Cómo se testea sin host |
|---|---|---|---|---|---|---|
| 1 | `files.authorized_keys` | `/root/.ssh/authorized_keys`, `/home/*/.ssh/authorized_keys`, `.../authorized_keys2`, `/etc/skel/.ssh/authorized_keys` | Lee archivo con `RootFS`; normaliza líneas (trim, ignora comentarios/blank); hashea cada clave normalizada + opciones; `line_hashes`; `meta.mode`. | 1 item por línea: key `path#sha256:<hashlinea>`; hash de la línea | high (clave nueva); medium (clave removida o cambio de modo) | Fixture rootfs con archivos 0600; test unitario con FS en memoria/temp; agregar línea en copia ⇒ diff added |
| 2 | `files.cron` | `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*` (Debian), `/var/spool/cron/*` (Gentoo), `/etc/cron.hourly|daily|weekly|monthly/*` | `TextFileProbe`: hash de archivo + `line_hashes`; ignora comentarios vacíos; `meta.mode`; no sigue symlinks fuera de root | item por archivo (key=path) | high (contenido nuevo/cambiado); medium (borrado) | Fixture con cron.d y crontabs; diff de líneas; test de archivo binario/no-UTF8 (trabaja a nivel bytes) |
| 3 | `files.local_d` | `/etc/local.d/*` (Gentoo/OpenRC), `/etc/conf.d/local` si existe | `TextFileProbe` + `meta.mode` (bit ejecutable); ausente si no hay dir | item por archivo | high (script nuevo o modificado); medium (removido) | Fixture endymion con `local.d/foo.start` 0755; cambio de modo ⇒ modified |
| 4 | `files.sway_autostart` | `~/.config/sway/config`, `~/.config/sway/config.d/*`, `~/.config/sway/autostart*`, `/etc/sway/config`, `/etc/sway/config.d/*` | Lee config; expande `include <glob>` relativos a `~/.config/sway` y `/etc/sway`; hashea cada archivo; extrae líneas `exec`, `exec_always`, `bindsym ... exec`, `include` a item virtual `sway.exec:<linea-hash>` para señalar agregados de autostart aunque el archivo entero cambie | archivos + `line_hashes`; item virtual por línea exec | high (exec nuevo/cambiado); medium (archivo modificado sin exec; se indica cambio) | Fixture con `include config.d/*` y glob; test de include recursivo/cycle-safe (límite 32 archivos); agregar `exec` ⇒ finding con preview |
| 5 | `files.sudoers` | `/etc/sudoers`, `/etc/sudoers.d/*` | `TextFileProbe`; si `EACCES` ⇒ coverage `permission_denied` y warning (no falla); `meta.mode` | item por archivo con `line_hashes` | high (cambio/agregado); medium (removido) | Fixture hellfish con `sudoers` 0440; test de EACCES con FS fake que devuelve `os.ErrPermission` (no depende de usuario real) |
| 6 | `files.ld_preload` | `/etc/ld.so.preload` | Lee archivo; si existe y tiene contenido no vacío ⇒ finding `high` directo (aunque no haya baseline); además item en baseline si existe | item `path`; finding directo si no vacío | high | Fixture con archivo vacío / con `/tmp/evil.so`; test sin baseline ⇒ finding directo |
| 7 | `system.users` | `/etc/passwd` | Parsea líneas `name:x:uid:gid:gecos:home:shell`; filtra shell "con login" = shell no vacío y no en `{/sbin/nologin,/usr/sbin/nologin,/bin/false,/usr/bin/false,/sbin/shutdown,/sbin/halt,/bin/sync}`; normaliza a `user:<name>` con hash de `uid:gid:home:shell`; caso especial `uid==0` y name != root ⇒ finding high directo | item por usuario: key `user:<name>`, meta `shell`,`uid`,`home` | high (usuario nuevo con shell o uid 0 extra); medium (cambio de shell/home/uid); medium (usuario removido) | Fixtures passwd con nologin/false/sync; usuario nuevo; shell cambiado; test uid 0 |
| 8 | `system.modules` | `/proc/modules` | Parsea primera columna (nombre de módulo); ordena; `line_hashes`/set hash; item por módulo `mod:<name>` (hash del nombre) o item único `proc.modules` con line_hashes | item por módulo | low (módulo nuevo; ruido esperable entre boots); medium si el módulo es de rootkit conocido? No lista negra en v1: low | Fixture `/proc/modules`; agregar módulo ⇒ finding low; módulo removido ⇒ info |
| 9 | `system.systemd_units` (Debian) | `/etc/systemd/system/**` (units, drop-ins `*.d/*.conf`, symlinks `.wants/`), `/usr/lib/systemd/system/**` cambios? Sólo `/etc` + `/run` (efímero se ignora) y `~/.config/systemd/user/**` | Recorre árbol con `ReadDir`/`Readlink`; item por archivo/symlink: key `unit:<relpath>`, hash de contenido o target del symlink; `meta.enabled` no hace falta (symlink en `.wants` es el estado); ignora `.gitkeep`; no sigue symlinks | item por unidad/drop-in/symlink | high (unidad/drop-in nuevo o modificado, symlink nuevo); medium (removido) | Fixture hellfish con `multi-user.target.wants/foo.service -> /etc/systemd/system/foo.service` y `foo.service.d/override.conf`; test symlink relativo/absoluto; cambio de target ⇒ modified |
| 10 | `gentoo.equery` (sólo Gentoo) | Paquetes instalados (`equery list -i -F '$category/$name'`) + `equery check -q` | Corre `equery list`, luego `equery check -q` en chunks de 150; parsea `!!!`; baseline guarda el set de mismatches (path+reason); diff ⇒ sólo mismatches nuevos/cambiados alertan | item `eq:<path>` hash `sha256:<reason>` | high (nuevo mismatch de checksum); low (mtime); info (mismatch resuelto) | `fakebin/equery` con salidas canned; tests de parser con `testdata/fixtures` de texto; test de timeout con runner fake que duerme/context cancelled; test emit lists vacío |
| 11 | `system.logins` | salida de `last -F -w -n 50` y `lastb -F -w -n 50` (si `last`/`lastb` existen) | Parsea registros (usuario, tty, host, tiempo); ignora `wtmp begins`, `reboot`, `runlevel`, `shutdown`; host `""`, `:0`, `localhost`, `tty*` son locales; item `login:<user>@<host>@<tty>` (éxito) y `fail:<user>@<host>` (fallidos agregados por hora? ver abajo) | items por login exitoso; resumen de fallidos | medium (login exitoso desde host remoto no visto; usuario nuevo con login); low (fuente de fallidos nueva); high si ≥20 fallidos en 24h desde una fuente | Fixture de texto `last`/`lastb` con formatos Debian/Gentoo; fixtures de líneas `wtmp begins`; test con clock fijo para ventana 24h |

### 6.2 Detalles de implementación por check

**`files.*` (TextFileProbe)**:
- Normalización: leer bytes; para archivos de texto: separar por `\n`, `TrimRight("\r")`, descartar líneas vacías y comentarios según check; hash SHA-256 de cada línea → `line_hashes`. `hash` = SHA-256 del join ordenado de `line_hashes` (así un reorder de líneas también cambia; para archivos cuyo orden no importa, p.ej. passwd? passwd importa poco, usar conjunto ordenado).
- `meta.mode` = `fmt.Sprintf("%04o", perm.Perm())`; `uid/gid` no se comparan salvo en authorized_keys/cron? No: evita ruido de packaging; el `mode` sí.
- Symlinks: `os.Lstat`; para archivos de config, si es symlink se hashea el target path + contenido? Regla: seguir symlink para leer contenido, guardar `meta.link_target`; si target cambia, hash cambia. Evitar loops con EvalSymlinks.
- `EACCES`: cobertura `permission_denied` (path), warning; no item. `ENOENT`: cobertura `absent`; no warning si path opcional; si glob sin matches: status `ok`, `items: 0` con `note: "no paths"`.

**`files.authorized_keys`**:
- Parseo de línea: formato OpenSSH `[options] keytype base64 [comment]`; ignorar opciones al hashear? Las opciones (`command=`, `from=`, `restrict`) importan: hashear línea normalizada completa (trim) para detectar cambio de opciones; mostrar en evidence el tipo de clave y un fingerprint sha256 de la clave (base64) + comment truncado a 40.
- Clave nueva ⇒ high; clave removida ⇒ medium (puede ser limpieza legítima; alertar por novedad); cambio de opciones ⇒ high (misma clave con opciones más permisivas).
- `meta.mode`: 0600/0644 no alerta por sí solo salvo cambio de baseline en modo (finding low/medium `permission`).

**`files.cron` / `files.sudoers` / `local.d`**:
- Para directorios usar `os.ReadDir` (no glob del shell).
- En Debian, crontabs en `/var/spool/cron/crontabs` son 0600 root:crontab; si EACCES → coverage skip.
- En Gentoo, considerar también `/etc/cron.*` si existen.
- `line_preview` en finding: sólo la primera línea cambiada/agregada, truncada a 80 caracteres, con `\t` visible; no guardar en baseline.

**`files.sway_autostart`**:
- Resolver `~` con `env.Home`; para tests `env.Home` apunta al home del fixture.
- Expandir `include` con `filepath.Glob` dentro de `Root`; límite duro 64 archivos y 1 MiB por archivo; registrar warning si se supera.
- Extraer líneas que matcheen regex `^\s*(exec|exec_always)\s+(.+)$` y `^\s*bindsym\s+.*\bexec\s+(.+)$`; item virtual `sway.exec:<sha256(linea normalizada)>`; también archivos completos.
- En tests, incluir un `include ~/.config/sway/config.d/*` (tilde) y relativo.

**`system.users`**:
- Considerar también `/etc/passwd-`? No.
- GECOS/home no hash? El hash incluye uid:gid:home:shell. Un cambio de gecos no alerta (ruido). 
- Usuario nuevo con shell ⇒ high; usuario nuevo sin shell (nologin) ⇒ info (no alerta? item en baseline igual; finding info no cuenta para exit? Los findings info no cuentan para exit 1; definir: severity info no cuenta para exit). Ver §3.4: "hallazgo" = severity ≠ info? Aclarar: exit 1 si hay findings con severity low/medium/high/critical; info no. En tabla de severidad, remociones de módulos info. Guardar esto en el modelo.
- `uid==0` extra ⇒ critical/high directo (aunque baseline lo tenga? Si baseline lo aceptó, no alertar; se reporta info? Solo novedad; pero un uid 0 extra en baseline es raro; seguir regla novedad).

**`system.modules`**:
- `/proc/modules` puede no existir en contenedor/fixture → coverage `skipped`; no finding.
- Normalizar nombre (primera columna, `-`→`_`? dejar tal cual).
- Módulo nuevo entre boots por hardware distinto (p.ej. conexión USB) ⇒ low; aceptar con `baseline`. Documentar en README que si molesta, re-baselinear después de cambios de hardware.

**`system.systemd_units`**:
- Sólo si `ID=debian`/family Debian y `/etc/systemd/system` o `systemctl` presente (chequeo por directorio; no invoca systemctl). Si no hay dir ⇒ `skipped`.
- Recorrer `/etc/systemd/system` recursivo (profundidad máx 4) + `~/.config/systemd/user` + `/etc/systemd/user`; ignorar `/run` (volátil) y `.wants` se incluye como symlinks para detectar enable/disable.
- Para symlinks: hash = sha256(target string) + `meta.target`; para archivos: hash del contenido normalizado (TextFileProbe, line_hashes).
- Key relativa al root lógico (`unit:etc/systemd/system/foo.service`), para que el fixture y el host tengan la misma forma.
- Diferenciar en finding: `unit_added`, `unit_modified`, `unit_removed`, `symlink_added`, `symlink_changed`, `symlink_removed`.

**`gentoo.equery`**:
- Chequeo previo: distro gentoo (`/etc/os-release` `ID=gentoo`), `equery` en PATH, `emerge` no activo; si falta tool ⇒ `skipped` + warning (cobertura).
- `equery list -i -F '$category/$name'` → lista de specs; si falla/timeout ⇒ warning, no corre check.
- `equery check -q <specs...>` en chunks de 150 con timeout global `--equery-timeout`; si un chunk da timeout, se aborta el check y se marca `timeout` (no se reintenta).
- Parser: líneas que matcheen `^!!!\s+(\S+)\s+has incorrect (MD5 checksum|mtime)`; normalizar path; si misma path aparece con checksum y mtime, conservar `checksum` (severidad mayor). Ignorar líneas ` * Checking ...`, ` * `, warnings de portage, ANSI escapes (strip `\x1b\[[0-9;]*m`).
- Baseline: items `eq:<path>` con hash `sha256:<reason>`; en `check`, mismatch nuevo o reason cambiado ⇒ high (checksum) / low (mtime); mismatch que desaparece ⇒ info (no alerta; no cuenta exit).
- Si no hay baseline de equery: no alertar; warning `sin baseline para gentoo.equery`.
- Test: fixture de salida con 3 mismatches; chunking con fake runner que registra args; timeout con fake runner bloqueante y timeout 10ms.

**`system.logins`**:
- `last -F -w -n 50` (si falla probar `last -w -n 50` sin `-F`); `lastb -F -w -n 50` (si falla, `lastb -w -n 50`); timeout 5s; si `last` no existe ⇒ skipped; `lastb` sin permisos (EACCES/`lastb: Could not open` en stderr/vacío) ⇒ coverage `permission_denied` con warning, no error.
- Parseo `last -F -w`: columnas: `user tty host [ip] Mon DD HH:MM:SS YYYY [still|gone...]`; tokenizar por whitespace; fecha con `-F` formato `Mon DD HH:MM:SS YYYY` (5 tokens); si parseo falla probar formato clásico `Mon DD HH:MM` sin año (usar año actual/clock); líneas que empiezan con `wtmp begins`, `btmp begins`, `reboot`, `shutdown`, `runlevel` se ignoran.
- `lastb`: mismo layout; usuario puede ser `unknown` o vacío; contar por `(user, host)` en ventana de 24h (usar `Clock`; registros con timestamp; si no hay año, asumir año actual y si es futuro >1d restar 1 año).
- Regla de novelty: items de éxito `login:<user>@<host>@<tty>` en baseline; host remoto = no vacío, no `:0`, no `localhost`, no `127.0.0.1`, no `::1`, no `tty*`/`pts/*`? (tty local = `ttyN`; ssh también puede venir de host remoto o localhost). Nuevo item con host remoto ⇒ medium; nuevo item local ⇒ info (no alerta); usuario nuevo con login ⇒ high? Si viene de host remoto medium, local info.
- Fallidos: agregar por `(user, host)` en ventana 24h; baseline guarda `fail:<user>@<host>` para fuentes ya conocidas; fuente nueva ⇒ low; ≥20 fallidos en 24h desde una fuente ⇒ high (direct finding, aunque sea conocida); no guardar cada evento como item para no inflar baseline. Para test, inyectar clock fijo.
- En hellfish, `btmp` suele ser root-only; con `CAP_DAC_READ_SEARCH` en systemd unit se cubre; en endymion sway user probablemente no → coverage `permission_denied`, warning.

### 6.3 Diff y fingerprints (`internal/baseline/diff.go`)

- Para cada `check` presente en `baseline ∪ current`:
  - keys en current y no en baseline ⇒ finding `added`, severidad según catálogo.
  - keys en baseline y no en current ⇒ finding `removed` (salvo checks que definan `removed => info`), severidad según catálogo.
  - misma key, distinto hash o distinto `meta.mode` ⇒ finding `modified`; si hay `line_hashes`, calcular `added_lines`/`removed_lines` y `line_preview` de la primera línea agregada/cambiada (contenido actual, redactado/truncado).
- `fingerprint = sha256(check + "\x00" + key + "\x00" + change + "\x00" + hashActual + "\x00" + hashBaseline)`. Removed usa `hashActual=""`.
- Orden de findings: fase asc, severidad desc (critical→info), check, subject.
- Un `Item` que aparece duplicado (misma key) ⇒ error de probe; se dedupe quedándose con el primero y warning.

### 6.4 Baseline y "solo novedad"

- `qwerty-posture baseline`: corre todos los probes de fase 1 (incluye `equery check` si Gentoo y `last`/`lastb` snapshot de exitosos; puede tardar; notifica al terminar). Escribe `baseline.json` atómico y `--quiet` opcional. Si había baseline, guarda copia `baseline.json.bak` (una sola).
- `check` nunca escribe baseline. Si un finding es legítimo, el humano corre `baseline` y desaparece en la próxima corrida.
- Cobertura: si un probe falló por permiso/timeout, **no** se actualiza su sección en baseline (el baseline viejo se conserva); en `check` no se reportan como removed los items de un probe que no pudo leer (importante para no falsos positivos de "borrado"). Regla: si probe status != ok, se omite el diff de ese check y se agrega warning.

---

## 7. Fase 2 — Vulnerabilidades según lo instalado

### 7.1 Detección de distro

- Leer `<Root>/etc/os-release`; parsear `ID`, `ID_LIKE`, `VERSION_ID`, `VERSION_CODENAME`, `PRETTY_NAME`.
- Clasificar: `gentoo` si `ID=gentoo`; `debian` si `ID=debian` o `ID_LIKE` contiene `debian`; `ubuntu` si `ID=ubuntu` (mismo camino Debian); otro ⇒ warning `distro no soportada`, fase 2 con cobertura skipped (fase 1 igual corre).
- Kernel: `<Root>/proc/sys/kernel/osrelease` (fallback comando `uname -r` si no existe) → `phase2.kernel.release`.

### 7.2 Gentoo: `glsa-check`

- Si `equery`/`glsa-check` faltan ⇒ `skipped` con warning.
- Comando: `glsa-check -t affected` (timeout 20s, nice 19). Salida puede venir por stdout o stderr y con prefijos tipo `This system is affected by the following GLSAs:`; parsear con regex `\b(?:GLSA-)?(\d{6}-\d{2})\b` → normalizar a `YYYYMM-NN`? GLSA IDs son `YYYYMM-NN` (6 dígitos + 2); normalizar `GLSA` prefix si aparece; ordenar únicos. Ignorar líneas que digan `This system is not affected` / vacío.
- Si exit code != 0 y no hay IDs: si stderr contiene error de DB/portage (`Unable to...`, `Permission denied`) ⇒ warning/degraded; si es simplemente "affected", parsear igual.
- Por cada GLSA (máx 20, timeout 5s): `glsa-check -d <id>` (dump, read-only) → extraer CVEs con regex `CVE-\d{4}-\d{4,}`; si falla, GLSA sin CVE igual es finding.
- Findings: uno por GLSA (`subject: GLSA-YYYYMM-NN`, severity: `high` si alguna CVE está en KEV, si no `medium`; `evidence`: cves, paquetes si el dump los trae). Fingerprint `glsa:<id>`.
- Test parser con fixtures: sin GLSAs, 1 GLSA con prefijo, 2 GLSAs con basura, dump con CVEs, dump fallido.

### 7.3 Debian: `debsecan` y fallback apt

**Debsecan (preferido)**:
- Sólo si `debsecan` en PATH y distro Debian/Ubuntu.
- Suite: `VERSION_CODENAME` de os-release (Debian 13 = `trixie`); si falta, derivar de `VERSION_ID` (`13`→`trixie`, mapa mínimo; si no, warning y usar fallback apt).
- Caché: `<cacheDir>/debsecan-<suite>.txt` + `.meta.json` TTL 24h (igual esquema §9). `--no-network`: no ejecuta debsecan; usa cache si existe (aunque esté stale, con warning); si no hay cache ⇒ fallback apt.
- Refresh (red permitida y cache viejo/ausente): ejecutar `debsecan --suite <suite> --format simple` con timeout 45s; capturar stdout; si exit != 0 y stdout vacío ⇒ error, mantener cache viejo; si stdout no vacío pero exit != 0 ⇒ usar igual con warning. Guardar stdout crudo atómicamente + meta (fetched_at, sha256, suite, exit).
- Parseo `--format simple`: una línea por CVE con paquetes: `CVE-2024-1234 pkg1 pkg2` (tolerante a sufijos); regex `^(CVE-\d{4}-\d{4,}|TEMP-[0-9A-Fa-f-]+|DSA-\d+(?:-\d+)?)\b(.*)$`; paquetes = `strings.Fields` del resto; ignorar líneas vacías o que empiecen con `#`; si una línea no matchea, contar `ignored_lines` y warning si >0. Si la salida no tiene ninguna línea CVE y exit 0 ⇒ 0 vulnerabilidades OK (distinguir de "sin datos": si el archivo cache está vacío y meta ok, es 0).
- Findings: uno por CVE con `evidence.packages` (lista de paquetes instalados afectados); severidad inicial `medium`, luego `prioritize` ajusta con KEV/EPSS/ransomware. Fingerprint `cve:<cve>` (dedupe CVE con varios paquetes; `packages` ordenados). También guardar `phase2.debsecan = {status, suite, source: network|cache, cvss?, count, ignored_lines}`.

**Fallback apt de seguridad** (si no hay debsecan/cache):
- NO ejecutar `apt update` ni `apt-get`; sólo `apt list --upgradable` (read-only, lee `/var/lib/apt/lists`; timeout 15s; `LC_ALL=C`). Si `apt` falta o falla ⇒ `phase2.debsecan/apt` skipped + warning.
- Parser por línea:
  - ignorar `Listing...` y vacías;
  - regex `^(\S+?)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from: (\S+)\]$` (ajustar a variantes sin `[upgradable from]`).
  - `pkg` = grupo 1; `suite` = grupo 2 (`trixie-security`, `bookworm-security`, `trixie-updates`, etc.); `newver` = 3; `arch` = 4; `oldver` = 5.
- Clasificar `security` si `suite` contiene `security`; esas son findings de fase 2 con severidad `medium` (sin CVE) `subject: pkg`, `evidence: {suite, oldver, newver, security: true}`; fingerprint `apt-security:<pkg>:<newver>`.
- Guardar todas las upgradables para fase 3 (`update_plan.packages`).

### 7.4 Feed CISA KEV + EPSS (priorización)

- Se refrescan/usan sólo en fase 2, nunca en fase 1. Respetan `--no-network`.
- **KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (JSON grande ~1-2 MB). Parsear `vulnerabilities[]`: `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, `requiredAction`, `notes`. Validar que sea JSON y tenga `vulnerabilities` (array); si no, no reemplazar cache. Map `cveID -> KeEntry`.
- **EPSS**: `https://epss.cyentia.com/epss_scores-current.csv.gz` (gzip, ~250k filas). Parsear streaming: descartar líneas `#...` (la primera trae `#model_version:...,score_date:...`; guardar `score_date`), header `cve,epss,percentile`, filas; quedarse sólo con CVEs del set `needed` (CVEs de GLSA/debsecan/apt fallback? apt no tiene CVE; set = CVEs locales + kernel CVEs KEV? para lookup alcanza con locales) para no cargar todo; validar gzip magic y header; si falla, mantener cache previo.
- **Cache/refresh**: ver §9. Edad > 24h ⇒ intentar refrescar si red permitida; timeout 15s; `If-None-Match`/`If-Modified-Since` con ETag/Last-Modified guardados; 304 ⇒ actualizar `fetched_at` sin bajar body; 200 ⇒ validar y escribir atómico; error/offline ⇒ usar cache existente aunque esté stale con `stale: true` y warning; sin cache ⇒ `missing`, warning, priorización degradada (sin KEV/EPSS), no falla.
- `--no-network`: no toca HTTP; usa cache; si cache existe stale, warning "usando cache de Xh"; si no existe, warning "sin cache de feeds (--no-network)".

**Priorización** (`vuln/prioritize.go`):
- Severidad de CVE:
  - en KEV ⇒ `critical`; si `knownRansomwareCampaignUse == "Known"` ⇒ evidence extra `ransomware: true`.
  - no KEV, EPSS ≥ 0.10 ⇒ `high`; EPSS ≥ 0.01 ⇒ `medium`; EPSS < 0.01 o sin EPSS ⇒ `low` (pero si GLSA/debsecan lo reporta, `low` no es info; cuenta exit 1).
  - orden: KEV primero; luego EPSS desc; luego severity; luego subject.
- `evidence.intel = {kev: bool, kev_date_added, ransomware, epss, percentile}`; `phase2.intel` incluye sólo CVEs con algún dato KEV/EPSS (no inflar).
- Sin feeds: severidad base `medium` (no se inventa high) y warning.

**Kernel** (`vuln/kernel.go`):
- `release` de `/proc/sys/kernel/osrelease`.
- Fuente local de CVEs de kernel: paquetes `linux-image-*` / `linux-headers-*` en debsecan (Debian) o CVEs de GLSA que mencionen `sys-kernel`/kernel en Gentoo si el dump lo trae.
- `kev_kernel_entries`: entradas KEV con `product` o `vendorProject` case-insensitive contiene `linux kernel`; se reporta `count`, `cves`, `latest_date_added` como contexto. No se afirma afectación si el CVE no está en fuente local; si coincide con CVE local del kernel, se marca `kernel_affected: true` en evidence del finding correspondiente.
- `local_source`: `debsecan|glsa|none`; si `none`, warning informativo "no hay fuente local de CVE de kernel; KEV kernel N entradas".
- Test: fixture KEV con "Linux Kernel"; fixture debsecan con `linux-image-amd64`; verificar que no se inventa finding kernel sin CVE local.

### 7.5 Adaptador VulnFox (opcional, no bloqueante)

- Interfaz `vuln.Enricher` con `Enrich(ctx, []CVE) (map[string]CVEIntel, error)`.
- Implementación `vulnfox`: `Available()` = `os.Getenv("VULNFOX_KEY") != ""` y `exec.LookPath("vulnfox")` ok. Invoca `vulnfox ...` (args configurable en constante; se define cuando esté la beta; por defecto no se invoca si no se conoce flag; v1 deja el adaptador como `Noop` y un `--vulnfox` experimental). Timeout 15s, `nice`; errores/timeout ⇒ warning `vulnfox: no disponible (sigo sin enriquecer)`, nunca falla ni bloquea. La key sólo se lee de env y no se loguea ni se escribe en el reporte; el proceso hijo la hereda si el CLI la espera en env.
- Tests: fake `vulnfox` en PATH que devuelve JSON; key ausente ⇒ no se ejecuta; fallo ⇒ warning y reporte sigue.
- Fuera de v1: `vulnfox scan --image` para contenedores (no hay contenedores en endymion/hellfish; documentar como pendiente).

---

## 8. Fase 3 — Plan de actualización (solo sugerencia)

- **Gentoo**: manager `emerge`.
  - Si GLSA afectadas: `glsa_commands: ["sudo glsa-check --fix <id>", ...]` (informativo).
  - Sugerencia base: `["sudo emerge --sync", "sudo emerge --update --deep --newuse @world"]` (si hay GLSAs, incluir además `sudo glsa-check --fix <ids>`; aclarar que `--sync` y emerge los corre el humano; el scanner no ejecuta ninguno).
  - Paquetes: si `equery`/repo local están disponibles podríamos listar `emerge -puDN @world`, pero **no se ejecuta emerge** en v1 para no tocar portage/locks; se limita a GLSAs + comando sugerido. (Opcional futuro: `emerge -p` con timeout, sólo si emerge no está activo; no requerido para aceptación.)
- **Debian**: manager `apt`.
  - `packages` de `apt list --upgradable` (§7.3) agrupados `security` y `other`.
  - `suggested_commands`: `["sudo apt update", "sudo apt upgrade"]`; si hay paquetes `kept back`/kernel, incluir nota `sudo apt full-upgrade` como alternativa; si hay kernel nuevo ⇒ `reboot_required: true` con nota.
  - `debsecan` GLSAs? No aplica; si `debsecan` marca `--only-fixed` packages, incluirlos en `packages.security` con CVE.
- **Nunca ejecuta** `emerge`, `glsa-check --fix`, `apt update/upgrade`, `systemctl`. El reporte muestra `update_plan` y el MD una sección "Para actualizar (manual)".
- `phase3` nunca genera findings que hagan exit 1 por sí sola (sólo `summary.phase3_items`); el exit 1 viene de fase 1/2. Recomendación: mostrar plan siempre, aunque fase 1 o 2 tengan hallazgos.
- Orden de salida: fases 1, 2, 3; en MD, el resumen de fase 1 arriba y el plan de actualización abajo.

---

## 9. Esquema de cache de feeds y estado

Cache dir `XDG_CACHE_HOME/qwerty-posture` (0700), archivos 0600.

| Archivo | Contenido | TTL | Metadatos |
|---|---|---|---|
| `kev.json` | Body CISA KEV crudo | 24h | `kev.meta.json`: `schema_version`, `source_url`, `fetched_at`, `etag`, `last_modified`, `http_status`, `sha256`, `bytes`, `feed_date` (`dateReleased`), `count` |
| `epss.csv.gz` | Gzip crudo EPSS | 24h | `epss.meta.json`: igual + `score_date` (del comentario `#score_date:...`), `model_version`, `rows` |
| `debsecan-<suite>.txt` | Stdout de `debsecan --format simple` | 24h | `debsecan-<suite>.meta.json`: `suite`, `fetched_at`, `sha256`, `exit_code`, `bytes` |
| `notify-state.json` | `{schema_version, hostname, fingerprints: [...], updated_at}` | — | dedupe de notificaciones; se purga a últimos 500 fingerprints / 90 días |
| `feed.lock` | archivo vacío | — | `flock` no bloqueante o espera corta (2s) para no duplicar refresh |

Meta común (`schema_version: 1`): `source_url`, `fetched_at` RFC3339, `etag`, `last_modified`, `sha256`, `bytes`, `status` (`ok|not_modified|error`), `parser_version`.

Reglas:
- `fresh` si `now - fetched_at < TTL` (24h) y `status == ok`; `stale` si existe y > TTL; `missing` si no existe.
- Refresh: GET con `Timeout=15s`, `User-Agent: qwerty-posture/<version>`, `Accept-Encoding: gzip` sólo para EPSS (usar `compress/gzip` manual; no confiar en auto-decompresión de Transport? `http.Transport` no descomprime automáticamente; si pedís gzip y recibís gzip, descomprimir; EPSS URL ya es `.gz`), límite `io.LimitReader` 64 MiB; validar parseo antes de reemplazar; escribir temp+rename; si falla, dejar cache anterior intacto y devolver `warning`.
- 304 ⇒ actualizar `fetched_at`/`last_checked_at` en meta sin tocar body.
- `--no-network` ⇒ no se abre conexión; se usa `stale` con warning (`feeds: cache de Xh, sin red`) o `missing`.
- Corrupción (JSON/gzip inválido, meta ilegible) ⇒ tratar como `missing` (mover a `.corrupt`? no escribir extra; sólo warning y reintentar si hay red) y no crashear.
- `feeds.kev`/`feeds.epss` en reporte: `{source: network|cache|missing, age_hours, stale, fetched_at, feed_date, warnings}`.
- Concurrencia: `feed.lock` con `flock`; si otro proceso refresca, esperar hasta 2s y releer cache; si no, usar lo que haya.

---

## 10. Formato JSON para waybar (`custom/posture`)

`waybar.json` (una sola línea, `0644`, escrito atómicamente al final de `check`):

```json
{"text":"posture !1","tooltip":"endymion · 2026-12-31 09:02\nF1 intrusion: 1 novedad (high)\nF2 vulns: 2 (KEV 0 · EPSS max 0.91)\nF3 updates: 12 (seguridad 3)\n⚠ equery timeout\nReporte: ~/.local/share/qwerty-posture/latest.md","class":"critical","alt":"qwerty-posture","percentage":0}
```

- Campos que waybar entiende: `text`, `tooltip`, `class`, `percentage`, `alt`.
- Mapeo `class` (contrato estable):
  - `ok`: sin findings, todas las fases ok.
  - `warn`: findings `low`/`medium` o `degraded`/warnings de cobertura, sin high/critical.
  - `critical`: cualquier finding `high`/`critical` (fase 1 novedad o fase 2, incluido KEV) o error fatal.
  - `stale`: `qwerty-posture waybar` detecta que `waybar.json` tiene más de 48h (o no existe); en ese caso imprime `{"text":"posture ?","tooltip":"Sin reporte reciente; correr `qwerty-posture check`","class":"stale","alt":"qwerty-posture"}`. El contenido de `waybar.json` no depende del reloj al escribirse.
  - `error`: si `waybar.json` existe pero es JSON inválido (se sobrescribe en la próxima corrida; waybar muestra error).
- `text` corto (≤ 14 chars visuales): `posture ✓`, `posture 3`, `posture !1` según severidad máxima y cantidad (critical/high → `!N`; medium/low → `N`; ok → `✓`).
- `tooltip` multilínea escapada con `\n`; incluye host, fecha, conteos por fase, peor finding (1 línea), warnings (máx 2) y ruta a `latest.md`; no incluye contenido sensible.
- Subcomando `qwerty-posture waybar`: lee `<dataDir>/waybar.json`; si está y mtime ≤ 48h lo imprime tal cual (re-serializado para asegurar una línea); si no, imprime el JSON de `stale`; nunca corre fases ni red; exit 0.
- Snippet para `~/.config/waybar/config.jsonc` (documentar en README; no se instala desde este repo):

```jsonc
"custom/posture": {
  "exec": "qwerty-posture waybar",
  "return-type": "json",
  "interval": 300,
  "signal": 8,
  "tooltip": true,
  "format": "{}"
}
```

`report.json` incluye además `report.waybar` con el mismo objeto (sin depender del archivo separado). Documentar en README que el módulo no ejecuta escaneos (sólo lee el resultado del último `check`).

---

## 11. Hooks e `install.sh`

### 11.1 endymion (Gentoo/OpenRC/sway)

- El hook real va en el repo `dotfiles-endymion` (issue aparte cuando exista el binario): línea en config de sway:
  `exec ~/.local/bin/qwerty-posture check --quiet` (o `exec_always` si se quiere cada reload; preferir `exec` una vez al inicio).
- En este repo se deja `deploy/sway/posture-exec.conf.example` con la línea y comentario de cómo probarla; README explica que `check` corre en background desde sway, con `notify-send` si hay sesión gráfica (sway la tiene: `WAYLAND_DISPLAY`/`DISPLAY`).
- En endymion el binario corre como el usuario de la sesión: los paths root-only (`/etc/sudoers`, `/root/.ssh/authorized_keys`, `lastb`) quedan en `coverage.skipped` con warning. Alternativa documentada: `sudo -E qwerty-posture check` manual o instalar como servicio OpenRC en una iteración futura (fuera de alcance v1).
- `install.sh --user` instala en `~/.local/bin/qwerty-posture` y datos en `~/.local/share/qwerty-posture`; no toca nada del sistema.

### 11.2 hellfish (Debian 13/systemd)

- `deploy/systemd/qwerty-posture.service` (system unit; `install.sh` reemplaza `__USER__` por `SUDO_USER`/`$USER`):
  - `Type=oneshot`, `ExecStart=/usr/local/bin/qwerty-posture check --no-notify --quiet` (log a journal; `--quiet` evita ruido en stdout; el reporte queda en disco).
  - `User=__USER__`, `Group=__USER__`, `AmbientCapabilities=CAP_DAC_READ_SEARCH`, `CapabilityBoundingSet=CAP_DAC_READ_SEARCH` (permite leer `sudoers`, `authorized_keys` de root y `btmp` sin ser root; read-only lint; si la versión de systemd no permite ambient caps, el servicio sigue pero coverage marca permission_denied; validar en dry-run/install y documentar).
  - Hardening: `NoNewPrivileges=yes` (si compatibility con ambient cap falla en prueba real, quitar NNP y justificar), `PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=%h/.local/share/qwerty-posture %h/.cache/qwerty-posture`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `LockPersonality=yes`, `TimeoutStartSec=6min`, `Nice=19`, `IOSchedulingClass=idle`.
  - `Environment=HOME=/home/__USER__`.
- `deploy/systemd/qwerty-posture.timer`: `OnBootSec=2min`, `OnUnitActiveSec=1d`, `Persistent=true`, `Unit=qwerty-posture.service`.
- `--user` instala `systemctl --user` units equivalentes (documentar que `OnBootSec` en user manager arranca al login salvo lingering; para boot real usar system unit con root/install normal).
- En hellfish sin sesión gráfica, `notify-send` no se usa (`--no-notify` en unit); salida al journal (`journalctl -u qwerty-posture`).

### 11.3 `install.sh`

- Flags: `--dry-run`, `--rollback`, `--user`, `--prefix <dir>` (default `/usr/local` o `~/.local` con `--user`), `--skip-build`, `--binary <path>`, `--wait-emerge <segundos>` (default 300), `--no-checks` (sólo tests; no usar).
- Flujo normal:
  1. Parse flags; set `set -euo pipefail`; no `sudo` interno (si falta permiso, explica y sale con 1).
  2. Preflight: distro (os-release), disco/RAM (§5.1), `emerge` activo ⇒ esperar/abortar, `go version` si va a buildear; en `--dry-run` imprime todo y hace los chequeos de sólo lectura; **no** escribe nada.
  3. Build (si no `--skip-build`/`--binary`): `cd repo`, `CGO_ENABLED=0 GOMAXPROCS=2 go build -p 2 -trimpath -ldflags "-s -w -X main.version=<ver>" -o build/qwerty-posture ./cmd/qwerty-posture`; verifica con `scripts/verify-static.sh` (si `file`/`ldd` disponibles; `ldd` debe decir "not a dynamic executable" o fallar con "static"). Si falla, aborta sin tocar destino.
  4. Snapshot para rollback: crea `manifest` en `<prefix>/share/qwerty-posture/install-manifest.tsv` (o `~/.local/share/...` con `--user`); por cada archivo destino que existe, copia a `<path>.qwerty-posture.bak.<timestamp>`; registra `action install|backup` y si el archivo/dir lo creó este install.
  5. Instala binario (`$prefix/bin/qwerty-posture`, 0755) y, si systemd unit (no `--user` y systemd presente): copia `qwerty-posture.service`/`.timer` renders a `/etc/systemd/system/` y ejecuta `systemctl daemon-reload` + `systemctl enable --now qwerty-posture.timer` **sólo** si no es dry-run. Para `--user`: `~/.config/systemd/user/` + `systemctl --user daemon-reload/enable --now`.
  6. No instala paquetes, no modifica `/etc` fuera de las units, no toca dotfiles/sway (eso es del repo de dotfiles), no corre `emerge`/`apt`.
  7. Salida: imprime resumen (archivos instalados, backups, cómo correr `qwerty-posture check`, cómo rollback).
- `--dry-run`: imprime cada archivo a crear/backupear, comandos de build/install/systemctl, chequeos de recursos/emerge y el plan de rollback; no ejecuta build ni escrituras ni systemctl; exit 0 si preflight ok (o 1 si falta recurso/permiso). Debe poder correrse en endymion y hellfish sin efectos.
- `--rollback`: lee manifest; `systemctl disable --now qwerty-posture.timer` si estaba; restaura backups o borra archivos creados; `systemctl daemon-reload`; borra manifest (y dirs vacíos que creó); no borra data dir/cache/baseline (el humano decide; se documenta); idempotente; si no hay manifest, avisa y exit 1.
- Tests: shellcheck no obligatorio; tests manuales/dry-run en CI local? Agregar `tests/install-dry-run.sh`? El plan puede incluir `scripts/test-install.sh` usando `--dry-run --prefix "$tmp"` y un PATH fake para `systemctl`; verificar que no escribe nada fuera del tmp. Incluir en archivos.

---

## 12. Plan de tests

### 12.1 Unitarios (sin host, sin red real)

Ubicación: `*_test.go` junto a cada paquete; `internal/testutil` provee `TempRoot(t)` (copia fixture a `t.TempDir()`), `FakeRunner` (responde por binario/args o devuelve error/timeout), `FakeClock`, `FakeFS` (puede simular EACCES), `LoadGolden`.

| Módulo | Casos | Fixture / entrada | Esperado |
|---|---|---|---|
| `env/osrelease` | Gentoo, Debian 13, Ubuntu, archivo ausente, comillas/escapes | strings de os-release | `Distro` correcto; error manejado |
| `probe/files` | hash estable; cambio de contenido; cambio de modo; `line_hashes` add/remove; EACCES; archivo binario; symlink; glob sin matches | tempdir + FS fake | Items/hashes/coverage correctos; sin panic |
| `probe/authorized_keys` | línea nueva, removida, opciones cambiadas, comentarios, blank | fixture `authorized_keys` | diff correcto, sin guardar base64 completo en evidence |
| `probe/cron` | cron.d nuevo, crontab usuario, línea agregada, comentario | fixtures Debian/Gentoo | finding line_preview; hash |
| `probe/locald` | script nuevo, modo +x cambiado, archivo removido | fixture endymion | severidad según tabla |
| `probe/sway` | `include` relativo, glob tilde, `exec` nuevo, `bindsym ... exec`, include cíclico, límite tamaño | fixture sway | items archivo + `sway.exec:*`; cycle-safe |
| `probe/sudoers` | cambio línea, removido, EACCES | fixture + FakeFS error | finding o coverage permission_denied |
| `probe/ldpreload` | vacío, no vacío, ausente, sin baseline | tempdir | finding directo high si no vacío |
| `probe/users` | nologin/false/sync ignorados; usuario nuevo con shell; cambio shell; uid 0 extra | strings passwd | items y severidades |
| `probe/modules` | módulo nuevo/removido; `/proc/modules` ausente | fixture | low/info/skipped |
| `probe/systemd` | unit nueva, drop-in, symlink `.wants` nuevo/cambiado, removido, symlink relativo | fixture hellfish | items y severidades |
| `probe/logins` | `last -F -w` Debian/Gentoo, sin año, `wtmp begins`, reboot, remoto vs local, `lastb` fallidos, ventana 24h, EACCES | strings + FakeClock | heurística y fingerprints |
| `probe/equery` | list+check limpio, 2 mismatches, checksum+mtime misma path, timeout, exit !=0, ANSI | FakeRunner + fixtures texto | set de mismatches; timeout degradado |
| `baseline/diff` | added/removed/modified; line_hashes; modo; orden estable; baseline ausente; schema desconocido; probe fallido no genera removed | structs | findings/fingerprints exactos; golden JSON |
| `vuln/glsa` | vacío, 1 GLSA prefijo, 2 GLSA + ruido, dump CVEs, dump falla, timeout | FakeRunner | GLSA IDs/CVEs/findings |
| `vuln/debsecan` | simple con CVEs+paquetes, TEMP, líneas raras, vacío válido, exit !=0 | fixture texto | parseo y `ignored_lines` |
| `vuln/apt` | `apt list --upgradable` security/updates/variantes; `Listing...`; vacío | fixture texto | packages security flag, old/new version |
| `vuln/kernel` | KEV Linux Kernel sin CVE local ⇒ sin finding falspositive; con debsecan linux-image ⇒ match | fixtures KEV/debsecan | `kernel_affected` correcto |
| `vuln/prioritize` | KEV⇒critical; EPSS≥0.10⇒high; 0.01⇒medium; sin datos⇒medium base; ransomware flag; orden | structs | severidad/orden/evidence |
| `feeds/kev` | JSON válido/inválido; cache TTL fresca/stale/missing; 304; error HTTP; límite tamaño | `httptest.Server` + temp cache | refresh/no refresh, stale warning, cache no pisada |
| `feeds/epss` | CSV.GZ fixture con comentarios/header/filtrado; gz corrupto; sin cache | fixture bytes + httptest | map sólo CVEs pedidos, score_date |
| `feeds/cache` | escritura atómica; meta; lock; corrupción | tempdir | archivos correctos; sin crash |
| `guard/resources` | disco ok/bajo, RAM ok/baja | lectores fake (statfs/meminfo) | error con mensaje claro / ok |
| `guard/emerge` | /proc ficticio con emerge/ebuild; sin emerge; lock | FakeFS/proc fixture | detección booleana |
| `guard/proc` | timeout mata proceso; args sin shell; LC_ALL=C; exit code capture | comando `sleep` fake / script | context deadline; no shell injection |
| `report/json` | golden report; orden phases; summary; schema; waybar mapping (ok/warn/critical/stale) | golden fixtures | `cmp` con `testdata/golden` |
| `report/markdown` | orden fases, secciones, sin secretos | golden | MD esperado |
| `report/notify` | sin DISPLAY⇒no llama; DISPLAY+notify-send⇒llama; dedupe fingerprints; `--no-notify` | FakeRunner/Notifier | llamadas exactas |
| `report/write` | atomic rename, permisos 0600/0644, lock concurrente, poda reports | tempdir | permisos/archivos |
| `plan/update` | emerge con GLSA, sin GLSA; apt security/other/kept-back/kernel reboot | structs | comandos sugeridos exactos; nunca ejecuta |
| `cli` | flags inválidos, `check` default, `--json` stdout puro, `--no-network`, exit codes 0/1, `--root` | app runner con fixtures | salida/exit |
| `vulnfox` | sin `VULNFOX_KEY` no ejecuta; con key+binary fake; error/timeout no bloquea; key no aparece en reporte | FakeRunner, env | warnings, no leak |

### 12.2 Integración (binario real sobre fixtures)

Ubicación `internal/cli/integration_test.go` o `tests/integration_test.go` (build tag `integration`? Mejor `go test ./...` los corre si son rápidos; compilan el binario una vez en `TestMain` con `go build -o t.TempDir()/qwerty-posture ./cmd/qwerty-posture`, `CGO_ENABLED=0`).

Escenarios:

| Escenario | Setup | Verificación |
|---|---|---|
| `endymion` feliz | `--root testdata/fixtures/endymion` copiado a temp, `PATH=testdata/fakebin:$PATH`, `XDG_DATA_HOME/CACHE_HOME` temp, `--no-network` | exit 0; JSON con `phase_order` 1→2→3; `phases[0].id==1`; archivos `latest.json/md/waybar.json` creados con permisos; sin warnings críticos; < 5s en CI |
| drift detection | correr `baseline` sobre fixture; agregar línea a `authorized_keys`/`cron`/`sway exec`/`sudoers`; correr `check` | exit 1; finding `intrusion` con subject correcto; `latest.md` lo muestra; baseline no se modificó |
| baseline ausente | check sin baseline | exit 0; warning `sin baseline`; coverage `no_baseline` |
| `hellfish` Debian | fixture hellfish; fake `debsecan` con CVEs, `apt` con security; feeds fixture cache; `--no-network` | exit 1; findings de fase 2 con packages; `update_plan.manager=apt`; systemd units detectadas; kernel section |
| offline sin cache | `--no-network`, cache vacío | exit 0 o 1 según fase 1/2; warnings de feeds missing; no intenta red (fakebin/httptest no recibe requests) |
| feeds refresh | `httptest` server local? El binario no tiene URL override por defecto; para tests, usar `QWERTY_POSTURE_*` override de URLs sólo en test (env var no documentada o flag oculto `--feed-base-url`)? Mejor: test unitario de `feeds` con `httptest`; integración usa cache fixture. | Sin red real. |
| timeout equery | fakebin `equery` que duerme; `--equery-timeout=50ms` | check termina < 1s; coverage timeout; warning; exit según otros findings |
| notify-send | fakebin `notify-send` registra args en archivo; env `WAYLAND_DISPLAY=wayland-0`; primera corrida con finding; segunda igual | primera llama notify-send; segunda no (dedupe); `--no-notify` no llama |
| waybar | tras check con finding, `qwerty-posture waybar` | una línea JSON válida con `text/class`; si se toca mtime a >48h ⇒ `stale` |
| `--json` pureza | correr con `--json` | stdout es JSON parseable (sin logs); logs a stderr |
| baseline/equery | fixture equery output; baseline; cambiar mismatch; check | nuevo mismatch ⇒ high; resuelto ⇒ info y no cuenta exit |
| permisos root-only | fixture con `sudoers` no legible (chmod 000 en copia; no correr como root? si CI root, usar FakeFS en unitario; integración puede verificar coverage `permission_denied` si `geteuid()!=0`, si root skip test) | warning/coverage; no crash |
| `install.sh --dry-run` | PATH fake con `systemctl`, `go`, etc.; `--prefix $tmp` | exit 0; no crea archivos en `$tmp`; imprime plan y rollback; no llama systemctl |
| `install.sh --rollback` | manifest/backup fixture generado por instalación fake en tmp | restaura archivos; idempotente |

Regla: los tests de integración **no** usan `/etc` real, `/proc` real ni comandos reales (siempre `--root` + `PATH` fakebin). Un test de auditoría verifica que `internal/` no contiene `"sh"`, `"emerge"` etc. en invocaciones (`exec.Command` sólo vía `guard` y con allowlist) y que no hay `os.WriteFile` fuera de `report`/`baseline`/`feeds`/`guard` (revisión manual/grep en builder).

### 12.3 Comandos de verificación

- `CGO_ENABLED=0 go test ./...` (con `-count=1`).
- `CGO_ENABLED=0 GOMAXPROCS=2 go build -p 2 -trimpath -ldflags "-s -w" ./cmd/qwerty-posture`.
- `go vet ./...`.
- `./scripts/verify-static.sh ./qwerty-posture`.
- En host (read-only, sin instalar): `./qwerty-posture check --no-notify --no-network --json | ...`; no ejecutar `install.sh` real sin sentinel/humano.

---

## 13. Orden de implementación para el builder

1. **Scaffold**: `go.mod` (go 1.27), `cmd/main.go`, `model`, `env` (os-release, kernel, RootFS), `guard/proc` + `nice`, `Makefile`. Tests base.
2. **Fase 1 archivos**: `probe` interfaces + `files.go`, `authorized_keys`, `cron`, `locald`, `sway`, `sudoers`, `ldpreload`, `users`, `modules`; `baseline` load/save/diff + fingerprints; fixtures endymion; tests.
3. **CLI + reporte**: `cli check`/`baseline`, lock, salida JSON/MD atómica, exit codes, `--json`, `--no-network` (stub), `--root`, `--data-dir`; golden; integración endymion happy + drift + baseline ausente.
4. **Fase 1 comandos**: `equery`, `logins` (last/lastb), `systemd` units + cobertura; fixtures hellfish/endymion; tests de timeout/parseo.
5. **Guardrails**: recursos, detección emerge, timeouts/phase budgets, ionice; tests.
6. **Fase 2**: distro routing; `glsa`, `debsecan`, `apt`; kernel; feeds KEV/EPSS cache+refresh offline; `prioritize`; VulnFox stub; fixtures/tests; integración hellfish + offline.
7. **Fase 3**: `plan/update` emerge/apt; sin ejecución; tests.
8. **Notificación y waybar**: `notify-send` con dedupe, `waybar.json`, subcomando `waybar`; tests.
9. **Deploy**: `deploy/systemd/*`, `deploy/sway/*.example`, `install.sh` (dry-run/rollback/manifest/preflight), `scripts/verify-static.sh`, `scripts/test-install.sh`; README (instalación, hooks, dry-run/rollback, limitaciones de permisos en endymion, waybar, feeds/offline, privacidad).
10. **Cierre**: `go test ./...`, build estático, `go vet`, integración; reporte de evidencia en issue (sin deploy real; hook en dotfiles-endymion queda como issue aparte según el issue original).

No avanzar a fases siguientes del orden sin tests de la anterior en verde.

---

## 14. Riesgos y mitigaciones

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Falsos positivos por cambios legítimos (updates de paquetes, configs, módulos entre boots) | Ruido/alerta innecesaria | Diff sólo contra baseline; `baseline` explícito; severidad low para módulos; `equery` mtime low; README explica re-baselinear tras updates; findings info no cuentan exit |
| Scanner corre sin root en endymion (sway exec) | No lee `sudoers`, `/root/.ssh`, `lastb`, crontabs root | Coverage explícita + warning; documentar `sudo -E qwerty-posture check`; hellfish con `CAP_DAC_READ_SEARCH`; nunca falla por EACCES |
| `equery check` lento (936 paquetes) y arranque > 60s | Se pasa la aceptación | Timeout por comando configurable (30s default), presupuesto de fase 1 45s, se ejecuta nice/ionice, sin paralelismo pesado; si vence ⇒ warning y sigue; medir en endymion real |
| `debsecan` requiere red/cambios de formato | Falla offline o rompe parser | Cache diario del stdout; `--no-network` no ejecuta; parser tolerante + `ignored_lines`; fallback `apt list --upgradable`; nunca falla el check por debsecan |
| Feeds caídos/cambiados/corruptos | Sin priorización o crash | Cache raw + meta + validación antes de reemplazar; timeout 15s; límite de tamaño; offline usa stale; sin cache degrada con warning; no bloquea fase 1 |
| `emerge`/portage en curso o repo bloqueado | Competencia/lock | Detección de emerge por /proc y lock; instalar espera/aborta; scanner omite `equery`; **nunca** invoca emerge ni sync |
| Disco/RAM insuficientes al compilar/instalar | Fallo a mitad / OOM | Preflight con statfs/MemAvailable en `install.sh` y Makefile; umbrales explícitos; aborta antes de build |
| Build compite con el sistema | Lentitud en PC de escritorio | `CGO_ENABLED=0`, `GOMAXPROCS=2`, `go build -p 2`, nice 19; await de emerge |
| Reportes filtran secretos | Fuga local | Baseline sólo hashes; evidence sin contenido de claves privadas (no se leen); previews truncados y sólo de configs; permisos 0600 en data dir; `VULNFOX_KEY` nunca se loguea |
| Waybar ejecuta el check caro | Lag/consumo | `qwerty-posture waybar` sólo lee JSON; scan sólo por timer/boot/sway exec; `waybar.json` atómico |
| Timer systemd y `notify-send` sin sesión | Fallo cosmético | `--no-notify` en unit; notificación sólo si `DISPLAY`/`WAYLAND_DISPLAY` y `notify-send`; errores de notify se ignoran |
| Concurrencia de dos `check` (boot + timer) | Reportes pisados | `flock` en `<dataDir>/lock`; si está ocupado, el segundo sale 0 sin escribir (o espera corto); lock de feed separado |
| Cambio de formato de `glsa-check`/`apt`/`last` | Parser roto | Parsers tolerantes + tests con fixtures reales de endymion/hellfish; `ignored_lines` warning; degradación sin crash |
| `equery check -q` con 936 specs (límite argv) | Falla de ejecución | Chunking de 150 specs por invocación; si un chunk falla, warning y se conserva lo parseado |
| `AmbientCapabilities` y hardening systemd incompatible en Debian 13 | Falta cobertura o servicio no arranca | Validar en `install.sh --dry-run` + prueba real con sentinel; fallback documentado: quitar ambient cap (coverage parcial) o correr `User=root` con data dir del usuario |
| Baseline inicial ruidoso o desactualizado | Alertas viejas | Primera corrida `baseline` como paso documentado; dedupe de notificaciones; reporte indica 'sin baseline' |
| Tests tocan host real | Resultados frágiles/efectos | `--root` + `PATH=testdata/fakebin` obligatorio en integración; unitarios con FakeRunner; nunca `/etc` real |
| `debsecan` desactualizado/obsoleto en Debian 13 | Resultados incompletos | Detectar versión/binario; si no está, fallback apt security; documentar en README |
| `lastb` requiere root y btmp rota | No detecta fuerza bruta | Coverage permission_denied; CAP_DAC_READ_SEARCH en hellfish; en endymion queda documentado y no falla |

---

## 15. Rollback

### 15.1 Rollback de instalación (operativo)

- `install.sh --rollback`:
  1. Localiza manifest (`<prefix>/share/qwerty-posture/install-manifest.tsv` para system; `~/.local/share/qwerty-posture/install-manifest.tsv` para `--user`).
  2. Si el manifest dice que se instaló timer/unit: `systemctl disable --now qwerty-posture.timer` (o `--user`); luego `systemctl daemon-reload`.
  3. Para cada archivo: si existe backup `.qwerty-posture.bak.<ts>`, lo restaura con `mv`/`cp` conservando modo; si el manifest dice `created`, lo borra; si era directorio creado y quedó vacío, lo borra.
  4. Borra manifest; imprime resumen; exit 0. Idempotente: segunda ejecución avisa "nada para revertir" y exit 0.
- **No** borra data dir/cache/baseline/reports (evidencia forense y baseline); el README documenta cómo limpiar manualmente: `rm -rf ~/.local/share/qwerty-posture ~/.cache/qwerty-posture` (comando manual, no automático).
- En endymion, si el hook de sway está en `dotfiles-endymion`, el rollback de ese hook es el revert del commit/issue en ese repo; `install.sh` no toca `~/.config/sway`.

### 15.2 Rollback de código/entrega (desarrollo)

- No hay migraciones de datos ni estado crítico; cada cambio en repo nuevo se revierte con `git revert`/rama nueva (nunca `--force`).
- Baseline: `baseline.json.bak` se conserva (una copia) por si un `baseline` nuevo se corrió por error; restaurar manualmente.
- Si una corrida de `check` falla a mitad, `latest.json/md/waybar.json` conservan la versión anterior (escritura atómica); el reporte de error se loguea a stderr/journal y se puede escribir `reports/...` sólo si el JSON se completó.

---

## 16. Lista de archivos a crear por el builder

1. `go.mod`
2. `Makefile`
3. `cmd/qwerty-posture/main.go`
4. `internal/cli/cli.go`, `check.go`, `baseline.go`, `waybar.go`
5. `internal/model/model.go`
6. `internal/env/env.go`, `osrelease.go`, `fs.go`
7. `internal/guard/guard.go`, `resources.go`, `emerge.go`, `proc.go`, `nice.go`
8. `internal/probe/probe.go`, `files.go`, `authorized_keys.go`, `cron.go`, `locald.go`, `sway.go`, `sudoers.go`, `ldpreload.go`, `users.go`, `modules.go`, `systemd.go`, `logins.go`, `equery.go`
9. `internal/baseline/baseline.go`, `diff.go`
10. `internal/vuln/vuln.go`, `glsa.go`, `debsecan.go`, `apt.go`, `kernel.go`, `prioritize.go`, `vulnfox.go`
11. `internal/feeds/cache.go`, `kev.go`, `epss.go`, `http.go`
12. `internal/plan/update.go`
13. `internal/report/report.go`, `write.go`, `markdown.go`, `notify.go`, `state.go`
14. `internal/testutil/testutil.go`
15. Tests `*_test.go` en cada paquete + `tests/integration_test.go` (o `internal/cli/integration_test.go`)
16. `testdata/fixtures/{endymion,hellfish,drift,feeds}/…`
17. `testdata/fakebin/{equery,glsa-check,debsecan,apt,last,lastb,notify-send,ionice,vulnfox,systemctl}` (scripts stub)
18. `testdata/golden/{endymion-report.json,endymion-report.md,hellfish-report.json,waybar-*.json,…}`
19. `deploy/systemd/qwerty-posture.service`, `qwerty-posture.timer`
20. `deploy/sway/posture-exec.conf.example`
21. `scripts/verify-static.sh`, `scripts/test-install.sh`
22. `install.sh`
23. `README.md` (instalación, `baseline`, hooks sway/systemd, waybar, `--dry-run`, rollback, offline, limitaciones de permisos, privacidad)
24. `.hermes/plans/2026-12-31-qwerty-posture.md` (este plan; mover si quedó staged)

---

## 17. Criterios de aceptación (mapa)

- [ ] `CGO_ENABLED=0 go test ./...` verde; `CGO_ENABLED=0 GOMAXPROCS=2 go build -p 2 ...` produce binario estático (§12, §13).
- [ ] `qwerty-posture check` en endymion < 60 s (presupuesto fase 1 45s; nice/ionice; timeout equery), read-only, salida con fase 1 antes de fase 2 (§5, §6, §8; medir en endymion real).
- [ ] Baseline + diff detecta cambios con archivos/cron simulados en tempdir (§6, §12: tests drift).
- [ ] Feeds KEV/EPSS cacheados; `--no-network`/offline sigue funcionando con aviso (§7.4, §9, tests feeds/offline).
- [ ] No instala ni actualiza nada; sólo plan + comando sugerido; nunca emerge/apt mutantes (§5.2, §8, auditoría de comandos).
- [ ] Chequeo previo de disco/RAM en instalador y build; detección emerge; paralelismo ≤2 (§5.1, `install.sh`, Makefile/tests guard).
- [ ] README + `install.sh --dry-run` y `--rollback` documentados y probados con fixture (§11, §12, §15).
- [ ] Hooks: ejemplo sway en repo y systemd service+timer (`OnBootSec=2min` + diario) con `install.sh`; hook real de endymion en issue aparte de `dotfiles-endymion`.
- [ ] JSON con `waybar` y `qwerty-posture waybar` para `custom/posture` (§10).
