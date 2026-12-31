# Reglas para agentes

Este repo sigue las reglas de la fábrica descritas en [ldgnu/qwerty-harness](https://github.com/ldgnu/qwerty-harness): roles, tablero y cierre se manejan ahí. Ante duda de proceso, el harness manda. Las reglas locales de abajo son el mínimo para tocar este repo.

## Flujo

- **Repo-first**: primero leé el código, el plan (`.hermes/plans/`) y el issue; verificá cada afirmación antes de escribir código o docs. No inventes flags, targets ni comportamiento.
- **Commits en `main`** para cambios chicos y directos. Cambios grandes (features, refactors, cambios de contrato) van en una rama propia y pasan por `judge` antes de mergear.
- No hagas `push --force` ni reescribas historia compartida.
- Al cerrar, dejá evidencia en el issue o en el PR (comandos corridos y resultado). No marques nada como hecho sin los tests verdes.

## Seguridad y host

- **No toques secrets**: ni claves, ni tokens, ni `.env`, ni `authorized_keys` reales. `VULNFOX_KEY` sólo se lee del entorno y nunca se loguea ni se escribe en reportes.
- **Read-only en el host real**: `qwerty-posture` no instala, no actualiza, no corre `emerge --sync`, `apt update`, `systemctl` mutante ni `sudo`. Sus fases 1 y 2 sólo leen; la fase 3 sólo sugiere comandos.
- Prohibido en el código de producción: invocar `emerge`, `apt-get`, `aptitude`, `systemctl`, `sh`, `bash` o `sudo`; los binarios externos pasan por la allowlist de `internal/guard`.
- No ejecutes `install.sh` real ni probes contra `/etc`, `/proc` o el home reales desde tests; usá `--root` con fixtures y `testdata/fakebin`.

## Código y tests

- **Sin dependencias externas en `go.mod`**: sólo stdlib. No agregues `require` sin justificación y aprobación explícita.
- **Tests con fixtures/fakebin**: unitarios con `testdata/fixtures`, `FakeFS`/`FakeRunner`/reloj fijo; integración con el binario real sobre copias temporales y `PATH=testdata/fakebin:...`, sin red real.
- Mantené el build estático: `CGO_ENABLED=0`, `GOMAXPROCS=2`, `-p 2`; `make test`, `make vet` y `make build` tienen que quedar verdes.
- Escrituras de archivos siempre atómicas y con permisos explícitos (`0600`/`0644`); nada de `os.WriteFile` en producción.
- **Español rioplatense** para docs, mensajes de usuario y commits: directo, sin emojis, sin voseo artificial ni inglés innecesario.
- Los docs de este repo son `README.md` (uso, salidas, hooks, limitaciones, privacidad) y este `AGENTS.md`; si cambiás comportamiento, actualizá ambos.
