# kubeguard

A fast, dependency-light CLI that scans your Kubernetes manifests for **security and reliability best-practice violations — before they reach a cluster.**

Think of it as a linter for your `*.yaml`: point it at a file or a directory, and it tells you which containers run as root, which images float on `:latest`, which pods have no resource limits or health probes, and more.

```
$ kubeguard examples/bad-deployment.yaml

HIGH    no-privileged-container    Deployment/web
    container 'web' runs in privileged mode (full host access)
HIGH    run-as-non-root            Deployment/web
    container 'web' may run as root (set securityContext.runAsNonRoot: true)
MEDIUM  no-latest-image-tag        Deployment/web
    container 'web' uses the ':latest' tag (pin a specific version)
...
FAIL 10 issue(s) in 1 object(s): 3 high, 4 medium, 3 low
```

## Why

In a real platform team, bad manifests are the #1 source of incidents: a missing resource limit takes down a node, a `:latest` tag makes a deploy unreproducible, a privileged container is a security hole. kubeguard catches these in code review or CI — cheap to fix there, expensive to fix in production.

It needs **no cluster and no kubeconfig** — it reads YAML, so it runs anywhere, including a pull-request check.

## Install

```bash
go install github.com/venkateswarisudalai/kubeguard/cmd/kubeguard@latest
```

Or build from source:

```bash
git clone https://github.com/venkateswarisudalai/kubeguard
cd kubeguard
make build      # produces ./bin/kubeguard
```

## Usage

```bash
kubeguard [flags] <path> [path...]
```

`<path>` is a YAML file or a directory (scanned recursively for `.yaml`/`.yml`).

| Flag             | Description                                        |
| ---------------- | -------------------------------------------------- |
| `-min-severity`  | Only report `low`, `medium`, or `high` and above   |
| `-no-color`      | Plain output (for logs / CI)                        |
| `-version`       | Print version                                       |

kubeguard **exits non-zero when it finds issues**, so you can drop it straight into CI:

```yaml
# .github/workflows/ci.yml
- run: kubeguard -min-severity high ./k8s
```

## The checks

| Rule                        | Severity | What it catches                                        |
| --------------------------- | -------- | ------------------------------------------------------ |
| `no-privileged-container`   | HIGH     | `securityContext.privileged: true`                     |
| `no-host-namespaces`        | HIGH     | `hostNetwork` / `hostPID` / `hostIPC`                  |
| `run-as-non-root`           | HIGH     | `runAsNonRoot` not set to true                         |
| `no-privilege-escalation`   | MEDIUM   | `allowPrivilegeEscalation` not set to false            |
| `no-latest-image-tag`       | MEDIUM   | image is `:latest` or has no tag                       |
| `set-resource-limits`       | MEDIUM   | container has no CPU/memory limits                     |
| `set-resource-requests`     | MEDIUM   | container has no CPU/memory requests                   |
| `read-only-root-filesystem` | LOW      | `readOnlyRootFilesystem` not set to true               |
| `liveness-probe`            | LOW      | no liveness probe                                      |
| `readiness-probe`           | LOW      | no readiness probe                                     |

## How it's built

```
cmd/kubeguard/      CLI: flag parsing, output formatting, exit codes
internal/rules/     The data model + every best-practice check (one func each)
internal/scanner/   Walks paths, parses multi-doc YAML, runs the rules
examples/           A "bad" and a "good" manifest to try it on
```

Adding a rule is a few lines: write a `func(Object) []Finding` in `internal/rules/rules.go` and append it to `All()`. See `rules_test.go` for the testing pattern.

## Development

```bash
make test     # run the unit tests
make vet      # go vet
make run      # scan the examples/ directory
```

## License

MIT
