# Krinos

> [!WARNING]
> **Krinos is no longer maintained, and it can miss vulnerabilities that are being exploited. Do not use it to gate a build.** This repository was archived on 2026-12-31. There will be no fixes and no new vulnerability data.
>
> Known problems in v0.2.4, the last release:
>
> - **An exploited vulnerability can be suppressed.** Log4Shell (CVE-2021-44228) under a path such as `site-packages` is ranked as noise, and the scan passes with exit code 0. Reports on container images can contain such paths.
> - **Exploited vulnerabilities reported by Grype are not recognised.** Grype's SARIF rule IDs do not match the exploited-vulnerability list, so those findings lose that evidence and are not merged with the same finding from Trivy.
> - **An unreadable report does not fail the scan** when another report can be read. Krinos prints a warning and can still exit with code 0.
> - **The exploited-vulnerability list stopped at CISA catalogue 2026.12.23.** Later entries are missing, and scan output does not say so. Versions 0.2.0 to 0.2.2 contain only a small hand-picked list.
>
> Use your scanner's own results instead, and check them against the current [CISA Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). If a workflow uses `Beeeeen/krinos`, remove that step.

**Your scanners find everything. Krinos tells you what to fix.**

[![CI](https://github.com/Beeeeen/krinos/actions/workflows/ci.yml/badge.svg)](https://github.com/Beeeeen/krinos/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](go.mod)

![Krinos turning 31 scanner findings into 6 to act on](docs/assets/demo.gif)

<sub>Recorded with v0.2.4 on the sample reports in [testdata/demo](testdata/demo).</sub>

Security scanners are built never to miss anything, so they report far more than anyone can read. Krinos reads the reports you already have, merges the duplicates, and ranks what is left by evidence. Then it can fail the build for the few that matter.

It is one offline binary with no dependencies and no account. It does not scan, and it does not send your reports anywhere.

## Try it

```bash
go install github.com/Beeeeen/krinos/cmd/krinos@latest
krinos scan trivy.json semgrep.sarif gitleaks.json
```

No Go? Download a binary from [Releases](https://github.com/Beeeeen/krinos/releases). Or run it in GitHub Actions, with annotations on the diff and a job summary:

```yaml
- uses: Beeeeen/krinos@v0.2.4
  with:
    reports: ./security-reports
    fail-on: act
```

[Full pipeline, inputs, outputs and other CI systems](docs/github-action.md).

## How it decides

| Question | How it knows |
| --- | --- |
| **How directly do you depend on it?** | Dependency manifests: direct or transitive, and development-only when the scanner reports it |
| **Is anyone exploiting this?** | A CISA Known Exploited Vulnerabilities snapshot from 2026-12-23, and EPSS if you supply a dataset |
| **What would a compromise reach?** | Path rules: auth, payments and crypto count for more; tests and vendored code for less |

Every line of evidence says how it was obtained. `✔ dataset` is a fact that was looked up, `· manifest` is structural evidence, and `· heuristic` is an informed guess.

**What it cannot do yet:** Krinos does not analyse your call graph, so it cannot prove that a vulnerable function is reachable. It reasons from manifests and paths, and says so in the output.

## Use it

Krinos reads whatever your pipeline already writes:

```bash
# point it at files
krinos scan trivy.json semgrep.sarif gitleaks.json

# or at the directory your CI collects reports into
krinos scan ./security-reports/

# report-only while you tune it, then turn the gate on
krinos scan --fail-on never ./reports/
krinos scan --fail-on act   ./reports/

# see everything, including what we dismissed and why
krinos scan --show all ./reports/

# machine-readable, with a versioned schema
krinos scan --format json ./reports/ > krinos.json
```

### Supported input

| Format | Produced by |
| --- | --- |
| Trivy JSON | Trivy — vulnerabilities, secrets and misconfigurations |
| Gitleaks JSON | Gitleaks |
| SARIF 2.1.0 | Semgrep, CodeQL, Checkov, Bandit, ESLint, OSV-Scanner, GitHub code scanning, … Grype loads, but see the warning above |

SARIF support is deliberate leverage: it is the closest thing this industry
has to a common tongue, so supporting it well means supporting dozens of tools
we never write an adapter for.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Gate passed |
| `1` | Gate failed — findings at or above the threshold |
| `2` | Usage or I/O error; the scan did not run |

## What you can rely on

- **Deterministic.** The same inputs produce byte-identical output, always. A
  gate whose verdicts move on their own is a gate the first inconvenienced
  engineer switches off.
- **Severity alone never breaks a build.** Something must argue a finding up —
  known exploitation, a sensitive code path, a direct dependency. Otherwise we
  are just a scanner that gates on labels.
- **Nothing is deleted, only folded.** Every suppressed finding keeps the
  reason it was suppressed, and `--show suppressed` prints them all.
- **A committed secret is never suppressed.** One in a test or docs folder ranks
  low and does not gate the build, but it stays on the watch list until someone
  confirms it is fake.
- **Secrets are never copied into output.** Krinos writes to CI logs and
  build artifacts. Echoing a live credential into them would make us the
  breach.
- **Ambiguity is reported, not guessed.** When a CVE could belong to several
  packages, Krinos reports it twice rather than attributing it wrongly.

The CISA catalogue is a snapshot and will not be updated again. `krinos version` prints its date.

[ARCHITECTURE.md](ARCHITECTURE.md) explains the design and its known gaps.

## Roadmap

| Version | What lands |
| --- | --- |
| v0.1 | Trivy / Gitleaks / SARIF ingest, dedup, three evidence layers, policy gate, JSON output |
| **v0.2** | **GitHub-native output — annotations, job summary, step outputs — plus the action and releases with checksums** |
| v0.3 | `krinos update` for the live KEV feed, `.krinos.yml` config, exceptions with expiry dates |
| v0.4 | More adapters: Grype native, OSV-Scanner native, npm audit (dev-dependency data), Checkov |
| v1.0 | Call-graph reachability for Go and JavaScript — the first evidence we will report as `call-graph` |
| v2.0 | Provenance: which lines were AI-generated, by what, and did a human review them |

## Contributing

Adapters are the highest-leverage contribution — every one makes Krinos useful
to a new audience without changing the engine. Start with
[CONTRIBUTING.md](CONTRIBUTING.md); the adapter interface is about forty lines.

## Licence

Apache 2.0. The patent grant is why: enterprise legal review reads that
clause, and MIT does not have one.

---

*Krinos — from κρίνω, to separate grain from chaff, and thereby to decide.*

---

*Krinos — from κρίνω, to separate grain from chaff, and thereby to decide.*
