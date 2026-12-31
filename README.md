# qwerty-posture

Chequeo de postura al arranque. Corre en tres fases estrictamente ordenadas:

1. **Intrusión** — ¿me metieron? Hashes propios y diff contra un baseline explícito.
2. **Vulnerabilidades** — qué CVEs afectan lo instalado, priorizadas con CISA KEV y EPSS.
3. **Plan de actualización** — sólo comandos sugeridos para `emerge` o `apt`; nunca ejecuta nada.

Es read-only sobre la máquina: no instala, no actualiza, no corre `emerge --sync` ni `apt update`, y no escribe fuera de `${XDG_DATA_HOME:-~/.local/share}/qwerty-posture/`, `${XDG_CACHE_HOME:-~/.cache}/qwerty-posture/` y el `notify-send` opcional.

Hosts objetivo:

- **endymion** — Gentoo, OpenRC, sway. El hook vive en la config de sway (`exec`, una vez al inicio de sesión).
- **hellfish** — Debian 13, systemd. El hook es un service oneshot + timer (al boot + diario).

Plan de diseño: [.hermes/plans/2026-12-31-qwerty-posture.md](.hermes/plans/2026-12-31-qwerty-posture.md).
Issue original: [ldgnu/qwerty-posture#1](https://github.com/ldgnu/qwerty-posture/issues/1).

## Uso

```
qwerty-posture [check] [flags]     corre fases 1→2→3 (default)
qwerty-posture baseline [flags]    crea/actualiza baseline de fase 1
qwerty-posture waybar [flags]      imprime waybar.json en una línea
qwerty-posture help                muestra la ayuda
```

Si no hay subcomando, o si el primer argumento es un flag, corre `check`.

### `check`

Flags reales:

| Flag | Default | Qué hace |
|---|---|---|
| `--json` | false | Imprime el `Report` JSON por stdout; avisos y errores por stderr. Igual escribe los archivos. |
| `--no-network` | false | No hace requests HTTP; usa cache y degrada con aviso si no hay. |
| `--no-notify` | false | No llama a `notify-send`. |
| `--root <dir>` | `/` | Root alternativo para tests o forense offline; no cambia las rutas de salida. |
| `--data-dir <dir>` | XDG | Override de `XDG_DATA_HOME/qwerty-posture`. |
| `--cache-dir <dir>` | XDG | Override de `XDG_CACHE_HOME/qwerty-posture`. |
| `--phase-timeout <dur>` | `45s` | Presupuesto de fase 1 y fase 2; `0` = sin límite. Negativo se rechaza. |
| `--equery-timeout <dur>` | `30s` | Timeout de `equery check`; máximo `120s`. |
| `--no-baseline` | false | Omite el diff contra baseline (diagnóstico). |
| `--quiet` | false | Sin salida humana por stdout; igual escribe archivos. |
| `--no-nice` | false | No baja la prioridad del proceso (tests; no en producción). |
| `--vulnfox` | false | Activa el adaptador experimental VulnFox si además hay `VULNFOX_KEY` y el binario `vulnfox`. |

En endymion/hellfish el uso normal es `qwerty-posture check --no-network --no-notify` para prueba manual, o el hook de sway/systemd que figure en tu config.

### `baseline`

Crea o reemplaza `baseline.json` de forma atómica. Es un paso explícito del humano: `check` nunca actualiza el baseline. Si el baseline anterior existe, guarda una copia en `baseline.json.bak`.

Flags: `--root`, `--data-dir`, `--quiet`, `--no-nice`, `--equery-timeout`, `--force` (permite reescribir un baseline incompatible o inválido).

Sólo novedades respecto del baseline generan findings. Si un cambio es legítimo, corré `qwerty-posture baseline` para aceptarlo. Sin baseline, `check` avisa y no alerta por fase 1 (salvo `ld.so.preload` no vacío, que se reporta directo).

### `waybar`

Lee `waybar.json` y lo imprime en una sola línea. No escanea, no hace red, no ejecuta fases. Acepta `--data-dir`.

## Salidas y ubicación

Data dir efectivo: `${XDG_DATA_HOME:-$HOME/.local/share}/qwerty-posture/` (o `--data-dir`). Se crea con modo `0700`.

```
<dataDir>/
├── baseline.json                         # 0600; sólo hashes y metadatos
├── baseline.json.bak                     # copia única al reemplazar baseline
├── latest.json                           # 0600; reporte completo de la última corrida
├── latest.md                             # 0600; resumen humano
├── waybar.json                           # 0644; JSON de una línea para waybar
├── reports/<hostname>/<YYYYMMDD-HHMMSS>.json   # 0600; historial, retiene los últimos 30
└── lock                                  # flock para evitar corridas concurrentes
```

Cache dir efectivo: `${XDG_CACHE_HOME:-$HOME/.cache}/qwerty-posture/` (o `--cache-dir`), modo `0700`:

```
<cacheDir>/
├── kev.json / kev.meta.json
├── epss.csv.gz / epss.meta.json
├── debsecan-<suite>.txt / debsecan-<suite>.meta.json
├── notify-state.json                     # fingerprints ya notificados
└── feed.lock                             # lock de refresh de feeds
```

Las escrituras son atómicas (temp en el mismo directorio + fsync + rename). Si una corrida falla a mitad, los reportes anteriores quedan intactos. Si hay otra instancia de `check`/`baseline` corriendo, la segunda sale con 0 sin escribir.

### Exit codes

| Código | Significado |
|---|---|
| `0` | Sin hallazgos que alerten. Puede haber warnings, cobertura incompleta, findings `info` y plan de actualización. |
| `1` | Hay al menos un finding con severidad `low`/`medium`/`high`/`critical`, o un error fatal (por ejemplo, no se pudo escribir el reporte). `info` no cuenta para exit 1. |

`baseline`: 0 si guardó, 1 si error. `waybar`: 0 siempre que pueda emitir JSON (incluso sin reporte o con archivo inválido); 1 sólo si falla la inicialización del entorno.

El campo `status` del reporte es `ok`, `findings`, `degraded` o `error`. El campo `coverage.skipped` lista los checks que no pudieron correr y por qué (`permission_denied`, `not_found`, `no_baseline`, etc.).

## Contrato waybar (`custom/posture`)

`waybar.json` es una línea con `text`, `tooltip`, `class`, `alt` y `percentage`.

Clases estables:

| Clase | Cuándo |
|---|---|
| `ok` | Sin findings, sin degradación ni warnings. |
| `warn` | Findings `low`/`medium`, o degradado/warnings/cobertura incompleta, sin `high`/`critical`. |
| `critical` | Al menos un finding `high`/`critical`, o error fatal. |
| `stale` | Emitida por `qwerty-posture waybar` si `waybar.json` no existe o tiene más de 48 h. |
| `error` | Emitida por `qwerty-posture waybar` si `waybar.json` existe pero no es JSON válido. |

`text` es corto: `posture ✓` sin alertas, `posture N` para `medium`/`low`, `posture !N` para `high`/`critical`. El `tooltip` incluye host, fecha, conteos por fase, el peor finding, hasta dos warnings y la ruta a `latest.md`.

Snippet para `~/.config/waybar/config.jsonc` (no se instala desde este repo):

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

El módulo no ejecuta escaneos: sólo lee el resultado del último `check`.

## Fase 1 — qué se chequea

Todos los probes son read-only y devuelven `ok | skipped | timeout | permission_denied | error` con cobertura explícita:

- `files.authorized_keys` — claves SSH por usuario; hashea cada línea normalizada y guarda tipo, fingerprint corto y comentario truncado. Nunca guarda la clave base64 ni el valor de `authorized_keys` en el reporte.
- `files.cron` — `/etc/crontab`, `/etc/cron.d/*`, crontabs de usuario y `/etc/cron.*`.
- `files.local_d` — `/etc/local.d/*` y `/etc/conf.d/local` (Gentoo/OpenRC).
- `files.sway_autostart` — config de sway, `include` y líneas `exec`/`exec_always`/`bindsym ... exec`.
- `files.sudoers` — `/etc/sudoers` y `/etc/sudoers.d/*`.
- `files.ld_preload` — `/etc/ld.so.preload`; si existe y no está vacío, finding directo `high` aunque no haya baseline.
- `system.users` — usuarios de `/etc/passwd` con shell de login; `uid 0` extra alerta `critical`.
- `system.modules` — módulos de `/proc/modules` (cambios `low`/`info`).
- `system.systemd_units` — unidades, drop-ins y symlinks en `/etc/systemd/system` y unidades de usuario (Debian).
- `gentoo.equery` — `equery list` + `equery check` en chunks de 150; mismatches nuevos por checksum (`high`) o mtime (`low`).
- `system.logins` — `last` y `lastb`; logins remotos nuevos y fuerza bruta (≥20 fallidos en 24 h desde la misma fuente).

La fase 1 no hace red.

## Fase 2 — vulnerabilidades y feeds

- **Gentoo**: `glsa-check -t affected` y `glsa-check -d <id>` (read-only).
- **Debian/Ubuntu**: `debsecan --suite <suite> --format simple` con cache de 24 h; si no está, falla o no hay red/cache, cae a `apt list --upgradable` (read-only) y reporta sólo las actualizaciones de `security`.
- **Kernel**: muestra release, fuente local de CVEs (`debsecan`/`glsa`/`none`) y cuenta las entradas KEV de Linux Kernel como contexto. No inventa afectación si no hay fuente local de CVE.
- **Priorización**: un CVE en KEV queda `critical` con flag de ransomware si aplica; si no, EPSS ≥ 0.10 → `high`, ≥ 0.01 → `medium`, menor o ausente → `low`; sin feeds disponibles la base es `medium`. Orden: KEV primero, luego EPSS descendente.

### Feeds y offline

El binario consulta dos feeds públicos con `GET`:

- CISA KEV: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- FIRST EPSS: `https://epss.cyentia.com/epss_scores-current.csv.gz`

Cache en `${XDG_CACHE_HOME:-~/.cache}/qwerty-posture/` con TTL de 24 h, timeout HTTP de 15 s, límite de 64 MiB, validación de JSON/gzip antes de reemplazar cache, `ETag`/`If-Modified-Since` y soporte de `304`.

`--no-network` no abre conexiones: usa cache fresca o stale con warning; si no hay cache, marca `missing`, agrega warning y sigue con priorización degradada. Un fallo de red, feed caído o cache corrupta tampoco bloquea la fase 1 ni el check.

### VulnFox (opcional, no bloqueante)

Con `--vulnfox`, si `VULNFOX_KEY` está definida y el binario `vulnfox` existe, se invoca `vulnfox enrich --json <CVEs>` con timeout de 15 s para enriquecer evidencia. Si falla, hay timeout o no está disponible, se agrega un warning y el reporte sigue. La key se lee sólo del entorno y no se loguea ni aparece en el reporte.

## Fase 3 — plan de actualización

Sólo sugiere; el binario nunca ejecuta ninguno de estos comandos.

- **Gentoo** (`manager: "emerge"`): sugiere `sudo emerge --sync` y `sudo emerge --update --deep --newuse @world`, más `sudo glsa-check --fix <id>` por cada GLSA afectada.
- **Debian/Ubuntu** (`manager: "apt"`): lista paquetes upgradables (marcando `security`) y sugiere `sudo apt update` y `sudo apt upgrade`; si hay kernel nuevo, agrega `sudo apt full-upgrade`, marca `reboot_required: true` y lo aclara en la nota.

La fase 3 no genera findings ni cambia el exit code.

## Instalación

Requisitos de build: Go ≥ 1.27, 512 MiB de RAM disponible (`MemAvailable`) y 1 GiB libre en el repo, `TMPDIR` y `GOCACHE`; 100 MiB libres en el prefijo de instalación. Si hay `emerge`/`ebuild` activo o existe `/var/lock/portage`, el instalador espera hasta `--wait-emerge` (default 300 s) y nunca mata procesos.

Probar primero sin efectos:

```sh
./install.sh --dry-run
```

`--dry-run` corre los checks de sólo lectura (recursos, `emerge`, `go`, permisos del prefijo) e imprime build, archivos, backups, commands de `systemctl` y plan de rollback; no compila, no escribe ni llama a `systemctl`.

Instalar:

```sh
./install.sh
```

Flags reales de `install.sh`:

| Flag | Uso |
|---|---|
| `--dry-run` | Muestra el plan y el preflight sin escribir ni buildear. |
| `--rollback` | Revierte según el manifest; es idempotente. |
| `--user` | Instala bajo `~/.local` y units systemd `--user`. |
| `--prefix <dir>` | Destino (default `/usr/local` o `~/.local` con `--user`). |
| `--skip-build` | No compila; usa `build/qwerty-posture` o `--binary`. |
| `--binary <path>` | Instala un binario ya compilado. |
| `--wait-emerge <seg>` | Espera máxima si hay `emerge` activo (default 300). |
| `--no-checks` | Omite checks de recursos/`emerge`/`go` (sólo tests). |

Qué instala:

- Binario en `<prefix>/bin/qwerty-posture` (0755).
- Manifest en `<prefix>/share/qwerty-posture/install-manifest.tsv`; si un archivo existía, guarda backup `<archivo>.qwerty-posture.bak.<timestamp>`.
- Si hay `systemctl`, instala `qwerty-posture.service` y `qwerty-posture.timer` en `/etc/systemd/system` (o `~/.config/systemd/user` con `--user`) con el usuario detectado (`SUDO_USER`/`USER`), ejecuta `daemon-reload` y `enable --now qwerty-posture.timer`.
- No instala paquetes, no toca `~/.config/sway` ni dotfiles, no ejecuta `emerge`/`apt` y no borra data dir, cache ni baseline.

Rollback:

```sh
./install.sh --rollback --prefix '/usr/local'
./install.sh --rollback --user
```

Deshabilita el timer si estaba instalado, restaura backups o borra archivos creados, limpia directorios creados por el installer y borra el manifest. No borra `${XDG_DATA_HOME:-~/.local/share}/qwerty-posture/` ni `${XDG_CACHE_HOME:-~/.cache}/qwerty-posture/`: si querés limpiar la evidencia, hacelo a mano.

### Hooks

**endymion (sway)** — el hook real va en `dotfiles-endymion` (issue aparte); en este repo está el ejemplo `deploy/sway/posture-exec.conf.example`. Línea sugerida en `~/.config/sway/config`:

```
exec ~/.local/bin/qwerty-posture check --quiet
```

Corre una vez al iniciar sesión como tu usuario; los paths root-only quedan en `coverage.skipped` con warning. Para probar a mano:

```sh
~/.local/bin/qwerty-posture check --no-network
~/.local/bin/qwerty-posture baseline
```

**hellfish (systemd)** — `deploy/systemd/qwerty-posture.service` y `deploy/systemd/qwerty-posture.timer`: oneshot con `User=__USER__`, hardening (`ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `Nice=19`, `IOSchedulingClass=idle`), `AmbientCapabilities=CAP_DAC_READ_SEARCH` para leer `sudoers`, `authorized_keys` de root y `btmp`, `ExecStart=/usr/local/bin/qwerty-posture check --no-notify --quiet`, timer con `OnBootSec=2min`, `OnUnitActiveSec=1d`, `Persistent=true`. El installer reemplaza `__USER__` y el prefijo. Logs:

```sh
journalctl -u qwerty-posture
```

Si `AmbientCapabilities` no funciona en la versión de systemd, el servicio igual corre y la cobertura marca `permission_denied`.

## Build, tests y guardrails

```sh
make build                 # preflight + CGO_ENABLED=0, GOMAXPROCS=2, go build -p 2 -trimpath -ldflags "-s -w"
make test                  # CGO_ENABLED=0 GOMAXPROCS=2 go test -p 2 -count=1 ./...
make vet                   # CGO_ENABLED=0 GOMAXPROCS=2 go vet -p 2 ./...
make verify                # build + test + vet
./scripts/verify-static.sh build/qwerty-posture   # incluido también en make build
./scripts/test-install.sh  # dry-run y rollback de install.sh en un prefijo temporal
```

`go.mod` no tiene dependencias externas (sólo stdlib). El binario se compila estático con `CGO_ENABLED=0` y `-p 2`, y `make build` / `make test` / `make vet` corren el target `preflight` que valida RAM, disco, `emerge` activo y Go ≥ 1.27.

Al escanear: nice 19 (`syscall.Setpriority`), `ionice -c 3` best-effort si existe, comandos sin shell con `LC_ALL=C`, timeout por comando y kill del process group al vencer, un proceso pesado a la vez, y allowlist cerrada de ejecutables (`equery`, `glsa-check`, `debsecan`, `apt`, `last`, `lastb`, `ionice`, `notify-send`, `vulnfox`). `emerge`, `apt-get`, `systemctl`, `sudo`, `sh` y `bash` están prohibidos en el código.

## Tests y qué cubren

Los tests unitarios no tocan el host real: usan fixtures en `testdata/fixtures`, `fakebin` en `testdata/fakebin`, `Root`/`FakeFS`/`FakeRunner`/reloj fijo.

- **env**: parseo de `/etc/os-release`, suites Debian y `RootFS` (join/glob).
- **probe**: hashes, modo, líneas, symlinks y EACCES; `authorized_keys` sin fuga de base64; cron/local.d/sudoers; sway con includes y ciclos; `ld.so.preload`; usuarios y módulos; systemd units; logins; `equery` con chunking, ANSI y timeout.
- **baseline**: diff added/removed/modified, previews, probes fallidos sin falsos `removed`, formato determinista.
- **feeds**: parseo KEV y EPSS gzip, refresh/304/stale/corrupto/offline, límites de tamaño y lock.
- **vuln**: GLSA, debsecan y fallback apt, kernel KEV sin falso positivo, priorización KEV/EPSS/orden, VulnFox opcional sin fuga de key.
- **plan**: comandos sugeridos de Gentoo y Debian, reboot por kernel.
- **guard**: disco/RAM, detección de `emerge`, allowlist, `LC_ALL=C` y kill por timeout.
- **report**: summary/status/waybar (ok/warn/critical/stale), markdown en orden de fases, permisos `0600`/`0644`, poda de historial, lock, notificación con dedupe y `--no-notify`.
- **auditoría**: sólo `guard/proc.go` invoca `exec.Command`, sin `os.WriteFile` en producción y allowlist sin binarios mutantes.
- **integración** (`internal/cli/integration_test.go`): compila el binario y corre contra fixtures copiados a temp con `--root`, `fakebin`, `--no-network`; cubre endymion baseline/happy/waybar, drift, hellfish con cache de feeds, offline sin cache, timeout de `equery`, dedupe de `notify-send`, flags/ayuda e `install.sh` vía `scripts/test-install.sh`.

## Limitaciones conocidas

- **Permisos**: corriendo como usuario común no se pueden leer `/etc/sudoers` (según distro/modo), `/root/.ssh/authorized_keys`, crontabs root ni `lastb` (`btmp`). No se lee `/etc/sudoers` si da EACCES: queda en `coverage.skipped` con `permission_denied` y warning; el check sigue. En hellfish la unit usa `CAP_DAC_READ_SEARCH`; en endymion, para cobertura completa hay que correr manualmente `sudo -E qwerty-posture check` o esperar un servicio OpenRC futuro.
- **`equery check` puede exceder el timeout**: con muchos paquetes (endymion tiene ~936) el default de 30 s puede no alcanzar. Ajustá con `--equery-timeout` (hasta `120s`); si vence, el check queda en `timeout`, se agrega warning y no se reintenta.
- **Kernel sin fuente local de CVE**: KEV lista CVEs de "Linux Kernel" sin rangos de versión. El kernel se reporta como contexto (`kev_kernel_entries`) y sólo se marca afectado si el CVE aparece en la fuente local (`debsecan` o GLSA); si no hay fuente local se emite un warning informativo.
- **Distro no soportada**: si `/etc/os-release` no es Gentoo/Debian/Ubuntu, la fase 1 corre igual pero la fase 2 queda `skipped` con warning y coverage `unsupported`.
- **Sin baseline no hay alertas de fase 1** (salvo `ld.so.preload` no vacío): la primera corrida es para revisar y crear `baseline`.
- **Cambios legítimos alertan una vez**: después de updates, cambios de hardware (módulos) o configs esperadas, re-baselineá. `baseline.json.bak` guarda una sola copia por si lo corrés por error.
- **`debsecan` depende de que esté instalado y de su formato**: si falta, falla o no hay red sin cache, se cae a `apt list --upgradable` y se avisa.
- **`install.sh` no usa `sudo` interno**: si el destino no es escribible o faltan permisos para `/etc/systemd/system`, explica y sale con 1; usá `--user` o `--prefix`.
- **`make verify-static` no existe como target**: la verificación estática se corre con `./scripts/verify-static.sh <binario>` y ya se ejecuta dentro de `make build`.

## Privacidad

- No sube datos de la máquina a ningún servicio.
- Los únicos requests HTTP que hace el binario son `GET` a CISA KEV y FIRST EPSS (y el enriquecimiento opcional a VulnFox si hay `VULNFOX_KEY` y `--vulnfox`). Con `--no-network` no se hace ninguno.
- Si `debsecan` está instalado y no usás `--no-network`, el propio `debsecan` puede consultar su fuente para refrescar su cache (eso lo hace el binario externo, no `qwerty-posture`).
- El baseline guarda hashes, modos y metadatos; no guarda contenido de archivos ni claves privadas (no se abren `*.pem`, `*.key`, `id_*`).
- De `authorized_keys` sólo se guardan hashes de línea, tipo de clave, fingerprint corto y comentario truncado; nunca el valor base64 de la clave.
- Los diffs de texto muestran a lo sumo una línea redactada a 80 caracteres; los archivos sensibles no se exponen completos.
- `VULNFOX_KEY` se lee sólo del entorno, no se loguea ni se escribe en el reporte.
- Los reportes y el baseline se escriben con `0600` en un data dir `0700`; `waybar.json` es `0644` para que lo lea el módulo.
