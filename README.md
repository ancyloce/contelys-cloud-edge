# Edge

Edge is the Contelys Cloud **deployable** that receives authoring and API traffic and routes calls between deployables. It hosts no domain and owns no persistent state (it shares only non-authoritative rate-limit counters in Valkey).

This **sub-repository** produces two distinct artifacts:
- **`contelys/edge` container image** ([Dockerfile](Dockerfile)) — stock Apache APISIX `3.21.0-debian` (digest-pinned, plus targeted Debian security upgrades) running in file-driven YAML mode (`deployment.role: data_plane`, `config_provider: yaml`), with no Admin API, no etcd, and no custom Lua.
- **`edge` Go CLI** (`cmd/edge/`) — shipped in the **tooling image** (not inside `contelys/edge`) to validate **route fragments**, render APISIX configuration with a trial load, and confirm that running instances have applied a **configuration revision**.

## Runtime & Listeners

Each Edge instance runs the `contelys/edge` image with its rendered `config.yaml` and `/etc/edge/routes/apisix.yaml` mounted (symlinked from `/usr/local/apisix/conf/apisix.yaml` so renaming a new file into `/etc/edge/routes/` reloads routes atomically without restarting).

| Listener | Default Port | Transport | Purpose |
| --- | --- | --- | --- |
| External | `9443` | TLS (or PROXY protocol + TLS) | Authoring app, API routes, and identity provider sign-in pages; enforces **traffic classes**, `forward-auth`, Valkey-backed rate limits, WebSocket proxying, and identity header stripping |
| Internal | `9444` | TLS | Deployable-to-deployable routing, identity provider back-channel logout, Prometheus `/metrics`, and health/revision endpoints |
| Loopback | `127.0.0.1:9080` | Plain HTTP (host-local) | Internal hop from `forward-auth` to Identity's authentication endpoint over mTLS |
| Control | `9090` | APISIX Control API (host-loopback) | Local liveness checks and loaded-route verification used by `edge confirm` |

## CLI Commands

The `edge` binary provides two subcommands. Every flag listed below is required, and positional arguments are rejected.

### `edge render`

Validates every deployable's **route fragment** against the embedded schema and OpenAPI contracts, renders `config.yaml` and per-instance `apisix.yaml` files into `--out`, and runs a trial load against the `contelys/edge` image via the Docker Engine API.

```sh
edge render \
  --instances <file> \
  --installation <file> \
  --fragments <dir> \
  --contracts <dir> \
  --secrets <dir> \
  --revision <commit> \
  --image <reference> \
  --out <dir>
```

### `edge confirm`

Polls a running Edge instance's internal and control listeners to verify that every worker has applied the expected configuration revision and digest from `--out`.

```sh
edge confirm \
  --out <dir> \
  --instance <address> \
  --revision <commit> \
  --internal <host:port> \
  --control <host:port> \
  --secrets <dir>
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Configuration rendered and passed trial load (`render`), or instance confirmed the revision (`confirm`) |
| `1` | Refused: a route fragment broke a rule (`render`), or the instance has not applied its distributed file (`confirm`) |
| `2` | Usage error or runtime failure (unreadable file, unreachable instance, or failed trial load) |

## Configuration & Rendering

- **Default image config**: [config.yaml](config.yaml) keeps the base image in file-driven data-plane mode (used during image scans); deployments mount the rendered `config.yaml` in its place.
- **Inputs to `edge render`**: installation settings (`--installation`), instance inventory (`--instances`), deployable route fragments (`--fragments`), OpenAPI contracts (`--contracts`), mounted secret/CA files (`--secrets`), and the Git commit serving as the configuration revision (`--revision`).
- **Atomic reload**: The container symlinks `/usr/local/apisix/conf/apisix.yaml` to `/etc/edge/routes/apisix.yaml`; deploying a new revision atomically replaces the file in `/etc/edge/routes/` and verifies convergence with `edge confirm`.

## Development & Verification

From the **parent repository** root (targets defined in [project.json](project.json)):

```sh
npx nx run edge:lint          # go vet, gofmt, seams/comments tests, gitleaks (Docker)
npx nx run edge:test          # unit tests
npx nx run edge:build         # compile check
npx nx run edge:image         # build contelys/edge Docker image
npx nx run edge:scenario-test # end-to-end Docker scenarios (depends on image)
```

Standalone inside this **sub-repository**:

```sh
GOWORK=off go test ./...
GOWORK=off go vet ./...
GOWORK=off go build -o /dev/null ./...
docker build --tag contelys/edge .
```

### Directory Layout

- `cmd/edge/` — CLI entry point for `edge render` and `edge confirm`.
- `internal/interfaces/commands/` — Flag parsing and exit-code handling for CLI subcommands.
- `internal/application/` — Route-fragment validation, rendering orchestration, trial-load coordination, and confirmation logic.
- `internal/infrastructure/` — Default listener/plugin templates (`defaults.yaml`), embedded fragment JSON Schema, Docker trial-load runner, and control/internal HTTP probes.
- `Dockerfile`, `config.yaml` — `contelys/edge` APISIX image definition and default file-driven config.
- `test/` — `seams`, `comments`, `scenario` tests, and test fixtures.

## Related Documents

Paths below resolve in a parent-repository checkout (some design and glossary files are not committed to this sub-repository):

- `contracts/openapi/` — OpenAPI contracts checked by `edge render` against route fragments.
- `docs/LAYOUT.md` — Repository layout and Nx target conventions (parent repository).
- `GLOSSARY.md` — Canonical domain terminology (parent repository).
- `docs/DESIGN.md` — Detailed design for Edge (local working copy).
