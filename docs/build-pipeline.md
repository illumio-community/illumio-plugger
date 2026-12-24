# Build Pipeline & Versioning

How plugins are built, versioned, and released across the Plugger ecosystem.

## Architecture

```
Developer                    GitHub Actions                   GHCR
────────                    ──────────────                   ────
                                                             
  git push main ──────────▶ plugins.yaml triggers
                            │
                            ├─ discover job
                            │  every dir with plugin.yaml
                            │  + Dockerfile whose
                            │  :{version} tag is not on GHCR
                            │
                            ├─ build job (one per plugin)
                            │  buildx: amd64 + arm64
                            │  push to GHCR ─────────────▶  ghcr.io/illumio-community/
                            │                                  plugger-{name}:{version}
                            │                                  plugger-{name}:latest
                            │
                          ▶ build.yml triggers
                            │  cli job (5 platforms)
                            │  GoReleaser snapshot
                            │  upload artifacts
                            │
                          ▶ build.yaml triggers
                            │  make build, make test
                            │  plugin pytest suites
                            │
  git tag v0.3.0 ─────────▶ build.yml only (cli job)
                            │  GoReleaser release
                            │  create GitHub Release
                            │  binaries, deb/rpm, cask
                            │  (no plugin images)
                            │
  push to docs/portal/ ───▶ pages.yml triggers
                            │  deploy to GitHub Pages
```

The repository has 34 plugins. 32 are built here; `policy-gitops` and
`policy-workflow` are built in their own repository (see below).

## Versioning

### Semver: MAJOR.MINOR.PATCH

| Bump | When | Example |
|------|------|---------|
| **PATCH** | Bug fix, typo, log change — no behavior change | 0.1.0 → 0.1.1 |
| **MINOR** | New feature, new config, new endpoint — backward compatible | 0.1.0 → 0.2.0 |
| **MAJOR** | Breaking change — YAML format, removed config, API change | 0.2.0 → 1.0.0 |

**Default:** bump MINOR on every meaningful change. PATCH for trivial fixes. MAJOR only on explicit decision.

### Where versions live

| Location | What it controls | Updated by |
|----------|-----------------|------------|
| `{plugin}/plugin.yaml` → `version:` | The plugin's version: shown by `plugger list`, `plugger status` and the dashboard, and used as the image tag | Developer (manual) |
| `{plugin}/.plugger/metadata.yaml` → `info.version:` | Informational; plugger does not read it. Keep it equal to `plugin.yaml` | Developer (manual) |
| Docker image tag | `ghcr.io/illumio-community/plugger-{name}:{version}`, the `plugin.yaml` version | CI pipeline (`plugins.yaml`) |
| `docs/portal/registry.json` → `version:` and `image:` | Version shown on portal and offered by `plugger outdated`; the image tag must equal `version` | Developer (manual) |
| Git tag | `v0.3.0` releases the plugger CLI only | Developer (`git tag`) |

### Version injection

Most plugin Dockerfiles accept a `VERSION` build arg that rewrites `info.version` in the image's `metadata.yaml`:

```dockerfile
ARG VERSION=0.1.0
RUN sed -i "s/^  version: .*/  version: \"${VERSION}\"/" /.plugger/metadata.yaml || true
```

The CI pipeline passes no `VERSION` build arg, so images built by CI carry the Dockerfile default in that field. This has no effect on plugger: it does not read `info.version`. The version it shows is `version:` from the `plugin.yaml` that the Dockerfile copies into the image at `/.plugger/plugin.yaml`.

## Building Locally

### Single plugin

Tag the image with the name from the `image:` line of the plugin's `plugin.yaml`; that is the image `plugger install plugin.yaml` looks for. The names do not all follow one pattern (`plugger-ai-security-report:latest`, but `pce-health-monitor:latest`).

```bash
cd ai-security-report
docker build -t plugger-ai-security-report:latest .

# With explicit version
docker build --build-arg VERSION=0.2.0 -t plugger-ai-security-report:0.2.0 .
```

### Install locally built image

```bash
plugger install plugin.yaml
plugger start ai-security-report
```

### Rebuild after code change

```bash
docker build -t plugger-ai-security-report:latest .
plugger restart ai-security-report
```

### All plugins

```bash
for f in */plugin.yaml; do
  d=$(dirname "$f")
  [ -f "$d/Dockerfile" ] || continue
  img=$(grep -E '^image:' "$f" | head -1 | awk '{print $2}')
  echo "Building $d as $img..."
  docker build -t "$img" "$d/"
done
```

## CI Pipeline

### `.github/workflows/plugins.yaml` (Build Plugin Images)

Triggers on every push to `main`, and manually from the Actions tab. Git tags do not trigger it.

#### Discover Job

```yaml
discover:
  outputs:
    matrix: ${{ steps.find.outputs.matrix }}   # {"include": [{"name": ..., "version": ...}]}
```

There is no static list of plugins. The job:
1. Takes every top-level directory that has both a `plugin.yaml` and a `Dockerfile`, except `policy-gitops` and `policy-workflow`
2. Reads `version:` from the `plugin.yaml`
3. Keeps the plugin if `ghcr.io/illumio-community/plugger-{name}:{version}` is not published yet (a manual run with `force` keeps every plugin)

So an image is built exactly when a plugin's version is bumped on `main`.

#### Build Job (one per plugin to build, in parallel)

Each plugin:
1. Sets up Docker Buildx + QEMU (for multi-arch)
2. Logs into GHCR with `GITHUB_TOKEN`
3. Builds `linux/amd64` + `linux/arm64` via `docker/build-push-action`, with no build args
4. Pushes two tags to `ghcr.io/illumio-community/plugger-{name}`: `{version}` and `latest`

### `.github/workflows/build.yml` (Build & Release)

Triggers on push to `main` and tags matching `v*`. It builds the plugger CLI only, no plugin images.

#### CLI Job (GoReleaser)

One job runs [GoReleaser](https://goreleaser.com) with `.goreleaser.yaml`:

- Builds the CLI for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`
  (`CGO_ENABLED=0`, version injected via `-ldflags`)
- Raw binaries keep the historical names (`plugger-linux-amd64`, `plugger-windows-amd64.exe`, ...)
  plus `SHA256SUMS`
- `.deb` and `.rpm` packages (amd64/arm64) via nfpm, with `packaging/plugger.service`
  and the `packaging/postinstall.sh` / `preremove.sh` scripts (service user, disabled unit)
- macOS tarballs + a Homebrew cask pushed to `illumio-community/homebrew-tap`
  (needs the `HOMEBREW_TAP_TOKEN` repository secret; without it the release still
  happens, just without the tap update)

On pushes to `main` it runs in **snapshot** mode (`release --snapshot`): everything is
built and uploaded as a workflow artifact, nothing is published. On `v*` tags it runs
`release --clean`, creating the GitHub Release with auto-generated notes and all of the
above attached. Reproduce locally with `make snapshot` (output in `dist/`).

### `.github/workflows/build.yaml` (Build & Test)

Triggers on push to `main` and on pull requests against `main`. One job runs `make build` and `make test`; a second job runs pytest for every plugin directory that has a `tests/` folder with `test_*.py` files.

### `.github/workflows/validate-plugins.yml` (Validate Plugin Manifests)

Triggers on pushes and pull requests that change a `plugin.yaml`, a `.plugger/metadata.yaml`, a plugin `Dockerfile`, `docs/portal/registry.json`, the validation scripts, `build.yml` or this workflow, and manually. Runs `.github/scripts/validate-manifests.py` and `.github/scripts/validate-registry.py`.

### `.github/workflows/pages.yml`

Triggers on push to `main` when `docs/portal/**` changes, and manually. Deploys the portal website to GitHub Pages.

## Image Naming Convention

| Image | Description |
|-------|-------------|
| `ghcr.io/illumio-community/plugger-pce-health-monitor:0.1.1` | The plugin's `version` from `plugin.yaml`; built once, when that version first reaches `main` |
| `ghcr.io/illumio-community/plugger-pce-health-monitor:latest` | Moved to the newest version built |

There are no major.minor tags and no commit-SHA tags. The registry (`docs/portal/registry.json`) points at the `:{version}` tag.

## Image Tagging Strategy

```
Push to main, plugin version not yet published:
  → {version}        (e.g. 0.1.1)
  → latest

Push to main, plugin version already published:
  → nothing is built

Tag v0.3.0:
  → no plugin image is built or tagged (CLI release only)
```

## Plugin Docker Image Structure

Every plugin image follows the same layout:

```
/
├── app/
│   ├── main.py              # Plugin entry point
│   ├── ai_advisor.py         # (optional) Additional modules
│   └── ...
├── .plugger/
│   ├── plugin.yaml           # Manifest (required to install by name or by image)
│   └── metadata.yaml         # Plugin metadata (ports, config, volumes, info)
├── data/                      # Persistent volume mount point
└── (most images: non-root user plugin, uid 1000)
```

### Base images

| Language | Base Image | Size |
|----------|-----------|------|
| Python | `python:3.12-slim` | ~150MB |
| Node.js | `node:20-slim` | ~200MB |
| Go | Built from source, `scratch` possible | ~15MB |

### Standard Dockerfile pattern (Python)

```dockerfile
FROM python:3.12-slim

# Dependencies first (layer caching)
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Non-root user
RUN useradd -m -u 1000 plugin

# Plugin code
COPY main.py /app/main.py

# Required: plugger reads both files from the image
COPY plugin.yaml /.plugger/plugin.yaml
COPY .plugger/metadata.yaml /.plugger/metadata.yaml

# Version injection
ARG VERSION=0.1.0
RUN sed -i "s/^  version: .*/  version: \"${VERSION}\"/" /.plugger/metadata.yaml || true

# Persistent data directory
RUN mkdir -p /data && chown plugin:plugin /data

USER plugin
WORKDIR /app
EXPOSE 8080
ENTRYPOINT ["python3", "main.py"]
```

## Release Process

### 1. Bump versions

Edit `plugin.yaml`, `metadata.yaml` and `registry.json` for changed plugins:

```bash
# Example: bump policy-resolver from 0.1.0 to 0.3.0
vim policy-resolver/plugin.yaml              # version: 0.3.0
vim policy-resolver/.plugger/metadata.yaml   # info.version: "0.3.0"
vim docs/portal/registry.json                # "version": "0.3.0" and "image": ".../plugger-policy-resolver:0.3.0"
```

`validate-registry.py` fails when the registry image tag differs from the registry `version`.

### 2. Commit and push

```bash
git add -A
git commit -m "Bump policy-resolver to 0.3.0"
git push
```

This triggers the CI pipeline, which builds and pushes `plugger-policy-resolver:0.3.0` and `plugger-policy-resolver:latest`. Plugins whose version did not change are not rebuilt.

The image of a brand-new plugin is a new GHCR package, and that is private until an org owner makes it public. Until then `plugger install` cannot pull it.

### 3. Tag and release (plugger CLI)

A git tag releases the plugger CLI. It builds and tags no plugin image; plugin versions are independent of the CLI version.

```bash
git tag v0.3.0
git push origin v0.3.0
```

This triggers:
- CLI binaries built for 5 platforms, `.deb`/`.rpm` packages, the Homebrew cask
- GitHub Release created with release notes, binaries, `SHA256SUMS` and packages

### 4. Users upgrade

```bash
plugger outdated                      # Shows new versions available
plugger upgrade policy-resolver       # Pulls new image, restarts
```

## External Project: illumio-policy-gitops

The policy-gitops and policy-workflow plugins live in a separate repo with their own CI:

**Repo:** https://github.com/alexgoller/illumio-policy-gitops

**Images:**
- `ghcr.io/alexgoller/illumio-policy-gitops:latest` (GitOps plugin)
- `ghcr.io/alexgoller/illumio-policy-workflow:latest` (Workflow plugin)

These are the image names in `docs/portal/registry.json`. The `plugins.yaml` workflow in this repository skips both plugins.

**CI:** `.github/workflows/build.yml` in that repo builds both images in parallel with the same multi-arch + version injection pattern.

## Troubleshooting

### Image not found on install

```
Error: pull access denied for plugger-my-plugin
```

The image hasn't been pushed to GHCR yet, or its GHCR package is still private (a new package is private until an org owner makes it public). To work with a local image, build it under the name in `plugin.yaml` first:
```bash
docker build -t plugger-my-plugin:latest my-plugin/
plugger install my-plugin/plugin.yaml
```

### Version mismatch

`plugger status my-plugin` shows `0.1.0` but you expected `0.3.0`:

1. Plugger shows `version:` from the manifest it read at install or upgrade time. Check the manifest in the image: `docker run --rm --entrypoint cat plugger-my-plugin:latest /.plugger/plugin.yaml | grep '^version'`
2. For a plugin from the registry, run `plugger upgrade my-plugin`: it pulls the registry image and re-reads the manifest
3. A plugin installed from a local `plugin.yaml` keeps the version it was installed with; `plugger restart` picks up a rebuilt image but not a changed manifest. The `VERSION` build arg does not change what plugger shows

### Build cache stale

If Docker serves a cached layer with old code:
```bash
docker build --no-cache -t plugger-my-plugin:latest my-plugin/
```

### Multi-arch build locally

Requires Docker Buildx:
```bash
docker buildx create --use
docker buildx build --platform linux/amd64,linux/arm64 \
  -t plugger-my-plugin:latest my-plugin/ --push
```
