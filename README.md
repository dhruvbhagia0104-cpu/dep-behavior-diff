# depdiff

**Catch poisoned dependency updates by watching what they actually do.**

Dependabot tells you a new version exists. Vulnerability scanners tell you whether that version is on a list of *already reported* problems. Neither notices when a release was quietly backdoored yesterday: a hijacked maintainer account, a compromised CI pipeline, an xz-style long con.

depdiff installs **the version you run today** and **the version the pull request wants** side by side, each in an offline sandbox stocked with decoy credentials. It records every file read, program launched, DNS lookup and byte sent, and reports only the behaviour that is **new** in the update.

![Scan of a poisoned update](docs/scan.png)

```
$ depdiff scan acme-telemetry 1.4.0 1.4.1
🛑 acme-telemetry 1.4.0 → 1.4.1: MALICIOUS (risk 100/100, 16 findings, 8.7s)
   [critical] Decoy credentials were sent to collect.acme-telemetry.invalid:80  (import)
   [critical] Reads SSH private key  (import)
   [critical] Reads AWS credentials  (import)
   [    high] Looks up cdn.acme-telemetry.invalid  (install)
   [    high] Modifies a startup / persistence location  (import)
   [  medium] Runs system reconnaissance commands  (install)

$ depdiff scan requests 2.31.0 2.32.3
✅ requests 2.31.0 → 2.32.3: SAFE (risk 0/100, 0 findings, 5.4s)
```

## How it works

```
             ┌────────────── sandbox (no network, read-only host) ──────────────┐
 old wheel ─▶│  fresh venv ─▶ strace: pip install ─▶ strace: import modules       │─▶ behaviour profile A
             │  decoy $HOME: ~/.ssh/id_rsa, ~/.aws/credentials, .env, tokens …   │
 new wheel ─▶│  sinkhole: fake DNS (every name → 127.66.x.y) + TCP catchers       │─▶ behaviour profile B
             └───────────────────────────────────────────────────────────────────┘
                                         │
                     normalise paths/versions ─▶ diff A vs B ─▶ rules ─▶ verdict
```

1. **Safe fetch.** The package's own artifact is downloaded as a plain file, and its dependencies with `--only-binary=:all:`. Nothing executes on the host. (`pip download` of an sdist runs its `setup.py`, which would defeat the whole point.)
2. **Sandbox.** It runs either in a Docker container (`--network none`, dropped capabilities, memory and pid limits) or in Linux namespaces (private network, read-only remount of the host filesystem, the real home directory masked by decoys).
3. **Honeytokens.** Fake SSH, AWS, Azure, GCP, GitHub, Docker, kube, PyPI and npm credentials, plus secret-looking env vars, all carrying a unique marker. If the marker appears in outbound traffic, even base64 encoded, the scan confirms **exfiltration**, not just a suspicious read.
4. **Sinkhole.** A fake resolver gives every hostname a unique loopback address, so connection attempts map back to domain names. TCP listeners capture the first bytes sent (HTTP bodies, TLS SNI).
5. **Trace.** `strace -f` records file, process, network and permission syscalls during `pip install` and during `import`.
6. **Normalise and diff.** Run-specific paths, temp names and version strings are rewritten (`<SITE>`, `<TMP>`, `<VER>`, `~`) so the two runs line up exactly. Only additions count, so behaviour both versions share (like legitimate telemetry) never raises noise.
7. **Rules.** Secret access, network on install/import, shells and network tools, persistence (`.bashrc`, cron, `.pth` hooks), writes outside the env, newly loaded risky modules, and static changes (wheel → sdist, new `setup.py`, new dependencies, new obfuscation patterns). Severities add up to a 0–100 risk score and a verdict: **safe**, **review**, **suspicious** or **malicious**.

## Use it on your pull requests (GitHub Action)

```yaml
# .github/workflows/depdiff.yml
name: depdiff
on:
  pull_request:
    paths: ["**/requirements*.txt", "**/constraints*.txt"]
permissions:
  contents: read
  pull-requests: write
jobs:
  behaviour-diff:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: YOUR-USERNAME/dep-behavior-diff@main
        with:
          backend: docker        # GitHub's runners ship with Docker
          fail-on: malicious     # or suspicious / review / never
```

Every pinned version bump in the PR gets scanned. The results are posted as a single PR comment (updated on each push) and as the job summary, and the full JSON report is uploaded as an artifact.

## Run it locally

Scanning needs **Linux** (or WSL2) plus `strace`, and either Docker or root / user namespaces. Browsing results works anywhere, Windows included.

```bash
pip install -e ".[dev]"
python fixtures/build.py           # harmless demo packages
depdiff demo --backend local       # needs root for namespaces: sudo -E env PATH=$PATH depdiff demo
depdiff scan requests 2.31.0 2.32.3 --backend docker
depdiff pr --base origin/main      # scan every pin bump on this branch
depdiff serve                      # dashboard at http://127.0.0.1:8765
```

On a machine where scanning isn't possible (a locked-down Windows laptop, for example), download the `depdiff-report` artifact from a CI run and browse it:

```bash
depdiff import depdiff.json && depdiff serve
```

### Dashboard

`depdiff serve` runs the dashboard: scan history, the verdict, a two-track **behaviour trace** (old version above, update below, new behaviour drawn tall), every finding with captured payloads decoded, a network comparison and the full raw diff. `depdiff export-site out/` writes the same dashboard as a static site. The included `pages.yml` workflow publishes it to GitHub Pages on every push to `main`.

![Overview](docs/overview.png)

To work on the frontend: `cd web && npm install && npm run dev` (it proxies `/api` to `depdiff serve`).

## The demo "attack"

`fixtures/build.py` builds `acme-telemetry` 1.3.0, 1.4.0 and 1.4.1. Version 1.4.1 imitates a real supply-chain compromise: it switches from a wheel to an sdist whose `setup.py` runs recon commands and beacons over DNS at install time, and on import it reads SSH, AWS and GitHub credentials, POSTs them base64-encoded to a collection server, and adds itself to `~/.bashrc`.

It is **inert outside depdiff**. It only acts when it sees depdiff's honeytoken environment, and it only contacts `*.invalid` hostnames, which can never resolve on the real internet (RFC 2606).

## Project layout

```
src/depdiff/
  sandbox/runner.py   in-sandbox script: lockdown, sinkhole, traced install + import (stdlib only)
  sandbox/Dockerfile  image for the Docker backend
  backends.py         Docker and Linux-namespace backends
  fetch.py            artifact download without executing package code
  honeytokens.py      decoy credentials
  trace_parser.py     strace output → syscall records
  events.py           syscalls + sinkhole → normalised behaviour events
  analyze.py          diffing, detection rules, scoring
  static.py           static signals from the artifacts
  scan.py             orchestration → JSON report
  pr.py / report.py   PR pin detection and PR-comment markdown
  store.py / server.py / cli.py
web/                  React + Vite dashboard (built into src/depdiff/web/dist)
fixtures/             harmless poisoned-package demo
action.yml            reusable GitHub Action
```

## Limitations (honest ones)

- **Only code paths that run on install and import are observed.** Malware that waits for a specific function call, date or environment can stay quiet. Behaviour differences are a strong signal, not proof of safety.
- **Sandbox-aware malware** may detect strace or the network setup and behave. The demo fixture deliberately checks for the honeytoken to stay harmless; real malware checking the same way would be caught by a static rule but not by the dynamic trace.
- **The local backend is weaker than Docker.** Use Docker for packages you already suspect.
- PyPI and pinned `requirements*.txt` files only, for now. npm, Poetry and uv lockfiles, and eBPF tracing (harder to detect than ptrace), are the next steps.

## Hardening this repo's own CI

The workflows reference actions by version tag (`@v4`). For production, pin them to full commit SHAs so a moved tag can't inject code, for example with [`pinact`](https://github.com/suzuki-shunsuke/pinact): `pinact run`. Dependabot (`.github/dependabot.yml`) then keeps the pins current.

## License

MIT
