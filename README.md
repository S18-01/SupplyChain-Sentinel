# SupplyChain-Sentinel

**A secure software supply chain, end to end.** Every change to this repository takes the same road to production: tests, code scanning, secret scanning, config scanning, image scanning, one release gate, then signing, an SBOM and build provenance. In Kubernetes, admission control refuses any image this pipeline did not sign.

### ▶ [Live interactive demo](https://supplychain-sentinel-liart.vercel.app)

Runs in your browser, no install needed.

```mermaid
flowchart LR
  PR[Change] --> T[Tests]
  PR --> S1[Semgrep<br/>code]
  PR --> S2[gitleaks<br/>secrets]
  PR --> S3[Checkov<br/>K8s + Dockerfile]
  PR --> B[Build image] --> S4[Trivy<br/>vulnerabilities]
  T & S1 & S2 & S3 & S4 --> G{Release gate<br/>policy/gate.yaml}
  G -->|BLOCK| X[Stopped, with a report on the PR]
  G -->|PASS, main only| P[Push by digest]
  P --> SG[cosign keyless signature] --> SB[SBOM attestation] --> PV[SLSA provenance]
  PV --> K[Kubernetes]
  K --> AD{Kyverno admission}
  AD -->|signed by this pipeline| RUN[Running]
  AD -->|anything else| REF[Refused]
```

[![SupplyChain-Sentinel live demo](docs/screenshot.jpg)](https://supplychain-sentinel-liart.vercel.app)

## Why it is built this way

| Decision | Reason |
|---|---|
| **Scanners report, one gate decides** | Each scanner runs report-only. `sentinel/gate.py` applies a single written policy to all of them, so the rules live in one reviewed file instead of five tool configs. |
| **Exceptions expire** | Accepted risk needs an id, a reason, an owner and an expiry date. When it expires, the pipeline blocks until someone renews it or fixes the issue. "Temporary" cannot become permanent by accident. |
| **The scanned image is the shipped image** | The image is built once, scanned as a tarball, and that exact image is pushed. Nothing is rebuilt after the gate. |
| **Keyless signing** | cosign signs with GitHub's OIDC identity through Sigstore. There is no signing key to steal or rotate. |
| **Admission checks the signer, not just a signature** | Kyverno only admits images signed by *this repository's* `pipeline.yml` on `main`. An image an attacker pushes to the same registry, even one signed by someone else, is refused. |
| **Digests, not tags** | Tags can be moved to point at other code. Deployments must reference `image@sha256:…`, enforced by policy. |
| **Defense in depth in the cluster** | Namespace enforces Pod Security `restricted`; the pod runs as non-root UID 65532 with a read-only filesystem, all capabilities dropped, seccomp, no service-account token, resource limits and default-deny network policy. |

## The pipeline proves its own controls

On every push to `main` the deploy job spins up a Kubernetes cluster (kind), installs Kyverno, deploys the signed image, smoke-tests it, and then **tries to break the rules on purpose**:

- deploys a pod whose image this pipeline did not sign → must be refused by `verify-sentinel-signature`
- deploys by tag instead of digest → must be refused by `require-image-digest`

The unsigned test pod passes every Pod Security rule, so the only possible reason for refusal is the missing signature. If either test is admitted, the pipeline fails.

Kyverno also applies the signature rule to Deployments, so a deploy by an unsigned tag is usually stopped by `verify-sentinel-signature` before `require-image-digest` runs. A tag that *does* point at a signed image is rewritten to its digest at admission (`mutateDigest`), so whatever runs is always pinned.

The test job also runs a **gate self-test**: a recorded risky change (`fixtures/bad/`: command injection and SQL injection flagged by Semgrep, a leaked AWS key, two vulnerable packages, a privileged root container) must be blocked, and a clean change must pass.

```
## ⛔ Release gate: BLOCK
| Check                 | Findings | Blocking |
| Code (SAST)           | 2        | 2        |
| Secrets               | 1        | 1        |
| Vulnerabilities       | 2        | 2        |
| Infrastructure config | 3        | 3        |
```

## DORA metrics

`python -m sentinel dora --live` reads this repository's pipeline history and reports deployment frequency, lead time for changes, change failure rate and time to restore, in DORA's Elite / High / Medium / Low bands. It runs after every deploy and writes to the job summary.

`fixtures/deploys.json` is a **synthetic** 30-day log used for tests and the demo, not real history.

## Run it locally

```bash
pip install -r requirements-dev.txt
pytest -q                                   # 24 tests

python -m sentinel gate --semgrep fixtures/bad/semgrep.sarif --gitleaks fixtures/bad/gitleaks.sarif \
  --trivy fixtures/bad/trivy.json --checkov fixtures/bad/checkov.json     # BLOCK, exit 1
python -m sentinel dora                     # DORA metrics on the synthetic log

docker build -t sentinel . && docker run -p 8080:8080 sentinel
curl localhost:8080/healthz
```

Verify a published image yourself:

```bash
cosign verify ghcr.io/s18-01/supplychain-sentinel@sha256:<digest> \
  --certificate-identity https://github.com/S18-01/SupplyChain-Sentinel/.github/workflows/pipeline.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/s18-01/supplychain-sentinel@sha256:<digest> -R S18-01/SupplyChain-Sentinel
```

## Layout

```
.github/workflows/pipeline.yml   the whole road to production
policy/gate.yaml                 release policy and time-limited exceptions
sentinel/gate.py                 the release gate (SARIF, Trivy, Checkov)
sentinel/dora.py                 DORA metrics
app/                             the small service being shipped
Dockerfile                       Chainguard base, non-root, no shell at runtime
k8s/app/                         hardened Deployment, Service, NetworkPolicy, namespace
k8s/policies/                    Kyverno: verify signature, require digest
k8s/tests/                       manifests the pipeline uses to prove the policies work
gitops/                          optional Argo CD Application
fixtures/                        recorded scanner output for a clean and a risky change
```

## Honest notes

- Third-party GitHub Actions are pinned to release tags and kept current by Dependabot. Pinning them to commit SHAs is the next hardening step.
- Checkov OSS reports no severities, so every failed check counts as MEDIUM and blocks. `CKV_DOCKER_7` (base image uses `:latest`) is accepted until 2027-06-30 because Chainguard's free images only publish `:latest`; Dependabot updates the base image weekly.
- The `fixtures/bad` scanner output is recorded, so the self-test does not depend on putting real vulnerable code or a real secret in the repository.

Built by [Siddharth Muragundla](https://siddharth-muragundla.vercel.app).
