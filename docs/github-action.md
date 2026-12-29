[← Krinos](../README.md)

# GitHub Action and other CI

Krinos speaks GitHub natively. One step gives you **inline annotations on the
diff**, a **job summary** on the run page, and **step outputs** the rest of
your workflow can branch on — no `jq`, no glue.

```yaml
- name: Triage security findings
  uses: Beeeeen/krinos@v0.2.4
  with:
    reports: ./security-reports
    fail-on: act
```

A complete pipeline:

```yaml
name: Security
on: [pull_request]

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run the scanners you already trust
        run: |
          mkdir -p reports
          trivy fs --format json --output reports/trivy.json .
          semgrep --sarif --output reports/semgrep.sarif .
          gitleaks detect --report-format json --report-path reports/gitleaks.json

      - name: Decide what actually matters
        id: krinos
        uses: Beeeeen/krinos@v0.2.4
        with:
          reports: reports/
          fail-on: act

      - name: Tell the team
        if: always()
        run: |
          echo "${{ steps.krinos.outputs.act }} to fix, \
                ${{ steps.krinos.outputs.suppressed }} suppressed, \
                ${{ steps.krinos.outputs.reduction }}% needed no action"
```

## Adopting it without breaking anyone's Friday

Turn the gate off first. Watch the numbers for a week. Then turn it on.

```yaml
- uses: Beeeeen/krinos@v0.2.4
  with:
    reports: reports/
    soft-fail: true        # never fails the step
    show: all              # print watch and suppressed too
```

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `reports` | `./security-reports` | Files or directories holding scanner output |
| `fail-on` | `act` | Gate threshold: `act`, `watch` or `never` |
| `soft-fail` | `false` | Never fail the step; branch on the outputs instead |
| `show` | `act` | `act`, `watch`, `suppressed` or `all` |
| `annotate` | `true` | Inline annotations on the changed lines |
| `annotate-watch` | `false` | Also annotate watch findings, as warnings |
| `ignore` | — | Fingerprints, CVEs or rule IDs to drop, one per line |
| `epss` | — | Path to an EPSS dataset |
| `json-out` | `krinos-report.json` | Where to write the machine-readable report |
| `version` | the action's ref | Pin the binary; pinning the action pins it for you |

## Outputs

`ingested` · `unique` · `duplicates` · `act` · `watch` · `suppressed` ·
`reduction` · `passed` · `report`

## Other CI

Krinos is a single binary and works anywhere:

```bash
krinos scan --format markdown reports/ > comment.md   # PR comments, chat
krinos scan --format json     reports/ > krinos.json  # dashboards
krinos scan --fail-on act     reports/                # any gate, any CI
```

Krinos runs offline. The KEV catalogue is bundled, so a scan in an air-gapped
runner behaves exactly like a scan on a laptop. It is a snapshot, so CVEs that
CISA adds after a release are not recognised until the next one; `krinos version`
prints its date. The action verifies the
binary's SHA-256 against the published checksums before running it — a
security tool that installs itself over an unverified download has no business
gating anyone's build.
