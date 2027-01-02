# Case Study: E-commerce Livestream Compliance Gateway

- Version status: v0.5.62, frozen as the final showcase version on 2026-12-29; no further version bumps
- Repository: `ecommerce-compliance-mcp`
- Chinese version: [CASE-STUDY.md](CASE-STUDY.md)

> **Current-version note**: this page is the frozen v0.5.62 showcase (2026-12-29); figures such as `317 passed` are from that snapshot. The current mainline is `v0.32.0`; see [README.md](README.md) and [RELEASE_NOTES.md](RELEASE_NOTES.md) for current acceptance numbers.

## In One Sentence

A pre-publication compliance gateway for livestream scripts, customer-service auto-replies, and short-video copy: deterministic rules provide low-latency checks, while offline-verifiable hash chains, signatures, witnesses, a transparency log, and fail-closed state machines keep audit evidence from being silently rewritten or rolled back.

## 1. Problem

E-commerce livestream copy must be checked before publication or automated delivery for absolute claims, false promises, medical efficacy claims, off-platform redirection, inducement tactics, and price/qualification evidence. Returning a single "compliant / non-compliant" label is not enough in practice; three problems must also be solved:

1. **Automation access**: the service must be callable over HTTP and usable from agent/MCP toolchains, with consistent results across both entry points.
2. **Explainable rules**: every hit must trace back to a rule group, legal/platform basis, severity, and matched span rather than a black-box score.
3. **Tamper-evident audit evidence**: logs, checkpoints, external archives, signing keys, and the monitoring receiver all need protection against deletion, modification, replay, and rollback.

## 2. Approach

### 2.1 Deterministic Rule Layer + Shared Service Layer

- Rule base v1.7: 24 rule groups, 385 terms, and 34 regex patterns covering the Advertising Law and publicly documented platform rules, with industry filters (`general / jadeite / cosmetics / food`) and platform filters (`douyin / kuaishou / shipinhao / taobao`).
- Input normalization handles full-width/half-width forms, traditional Chinese, inserted characters, and emoji before term/regex matching, span deduplication, and ordinal disambiguation such as "第一".
- REST and MCP share `app/service.py`, returning the same structured result for single checks, batch checks (up to 50 items), and rule queries.

### 2.2 Offline-Verifiable Audit and External Evidence Chain

- **Audit chain**: JSONL records carry `seq / prev_hash / entry_hash`, with rotation segments, optional HMAC, Ed25519 signatures, a multi-key trust store, key revocation and CRLs, head anchors, and anchor history; evidence bundles can be verified offline for chain integrity, signatures, and anchors.
- **External collection chain**: a collector pulls signed checkpoints into an append-only archive and supports multi-mirror consistency/repair, segmented witness history, external rollback anchors, role-separated keys, an external signer protocol, pinned-signer bundles, and a hash-chained signer-call audit log.
- **Transparency log and monitoring**: a reference transparency log service implements RFC 6962-style Merkle trees with inclusion and consistency proofs; a monitor compares multiple mirrors and emits chained signed attestations plus signed failure-alert envelopes.
- **Alert receiver**: an idempotent ledger, signed receipts, and checkpoints; strict-majority quorum across multiple witnesses; policies, trust roots, root configs, anchor-pin policies, and state anchors support sequence chains, persisted anti-rollback state, root-key rotation/revocation, and fail-closed validation.

### 2.3 Fail-Closed, Evidence-Driven Engineering

- Exit codes are consistent: `0` success, `1` verification failure, `2` invalid arguments/dependencies/structure. Arguments are validated before any write, and failure paths leave zero writes.
- Persisted state follows "validate -> cross-process file lock -> re-validate -> temp file + `fsync` + `os.replace`". State transitions distinguish `initial / advance / idempotent` and reject rollback, same-sequence fork, and sequence gaps.
- Acceptance is not unit tests alone: each iteration runs rule evaluation, full pytest, Docker image build and smoke tests, and four-phase live checks on dev/prod with reproducible evidence.

## 3. Key Results

| Area | Result | Verification |
|---|---|---|
| Rule-layer evaluation | 95/95 passed; high-risk 51/51; clean-sample false positives 0/35; `expect_any` 32/32 | `python scripts/evaluate.py --out reports/BENCHMARK.md` |
| Automated tests | 317 passed, 1 pre-existing dependency deprecation warning; 55 test files | `python -m pytest -q` (243.35s in the final record) |
| Live acceptance | dev/prod post / final / observe / probes phases all exited 0; 235 probe result keys per environment, 470 total across 31 probe suites | v0.5.62 live acceptance records |
| Containers and deployment | `0.5.62` and `0.5.62-mcp` images built; dev/prod API, MCP, and Caddy healthy; `/healthz` reports `service_version=0.5.62` | Docker build, smoke test, and container snapshots |
| Code scale | 28 Python scripts under `scripts/` (evaluation, verification, collection, receiver, and operations tools); about 35k lines in app + scripts and 39k lines in tests; 24 rule groups / 385 terms / 34 regex patterns | Repository statistics |

> Note: the 95-case rule evaluation is a self-built repository benchmark, not an independent third-party evaluation. It covers the rule layer only, not LLM semantic checks, multilingual coverage, or real production traffic.

## 4. Engineering Implementation

- **Entry points**: `app/main.py` (FastAPI REST), `app/mcp_server.py` (stdio / streamable-http MCP), and `app/service.py` (shared orchestration).
- **Detection core**: `app/engine.py`, `app/normalize.py`, and `rules/ecommerce_rules.json`; rule loading, normalization, regex matching, span deduplication, and severity output are decoupled.
- **Audit and signing**: `app/audit.py`, `scripts/verify_audit_bundle.py`, `scripts/generate_audit_signing_key.py`, and `scripts/sign_revocation_list.py`.
- **External evidence chain**: `scripts/fetch_audit_checkpoint.py`, `scripts/external_anchor.py`, `scripts/transparency_log_service.py`, and `scripts/transparency_log_monitor.py`.
- **Alerts and receiver**: `scripts/monitor_alert_checkpoint_witness.py`, `scripts/monitor_alert_receiver.py`, and companion signing/verification CLIs.
- **Quality gates**: `tests/` covers rules, REST/MCP, audit chains, external collection, transparency log, monitoring attestations, quorum receiver, and policy/anchor state chains; `scripts/docker_smoke.py` performs container-level acceptance.
- **Documentation**: REST in [docs/api-spec.md](docs/api-spec.md), MCP in [docs/mcp.md](docs/mcp.md), Docker/deployment in [docs/docker.md](docs/docker.md) and [deploy/README.md](deploy/README.md).

## 5. Honest Limitations

1. **Rules are not semantic understanding**: the self-built 95 cases are limited and do not replace real traffic sampling, legal review, or third-party evaluation; semantic implication, multilingual text, and contextual irony are outside the deterministic rule layer.
2. **The evidence chain still has a trust root**: signatures rely on locally/offline-held root keys; there is no HSM, online timestamping, remote deletion-resistant storage, or cross-host consensus. Optional persisted anti-rollback state and strict modes only take effect when deployment configuration actually enables them and protects that configuration with read-only controls.
3. **Whole-snapshot rollback still needs an external constraint**: chained anchors and persisted state detect rollback, fork, and gaps relative to the local high-water mark, but if an attacker rolls back data, signatures, state, and configuration together to one old consistent snapshot, a single host sees a self-consistent old state. Read-only mounts, immutable backups, or an independent external monitor pinning the latest watermark are still required.
4. **The transparency log is a reference implementation**: `scripts/transparency_log_service.py` demonstrates and tests Merkle/inclusion/consistency proofs; it is not a public third-party transparency log and does not by itself provide public auditability.
5. **Acceptance runs on a single-host dev/prod setup**: Docker and the four-phase live checks ran on one WSL/Docker host; there is no multi-node concurrency, capacity stress testing, fault injection, or SLA proof.
6. **Compliance findings are not legal advice**: rule hits are pre-publication risk signals; final decisions require product context, jurisdiction, platform rules, and legal review.

## 6. 30-Second Verification

Run from the repository root with dependencies installed:

```bash
# 1) Rule-layer evaluation, about 1 second
python scripts/evaluate.py --out reports/BENCHMARK.md
# Expected: total=95 passed=95 pass_rate=1.000 / high=51/51 clean_fp=0/35 / expect_any=32/32

# 2) Fast rule/evaluation tests, about 1-2 seconds
python -m pytest -q tests/test_engine.py tests/test_benchmark.py
# Expected: 18 passed

# 3) Focused final-version anchor-chain and persisted anti-rollback tests, about 4-9 seconds
python -m pytest -q tests/test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_chain.py
# Expected: 3 passed
```

Optional container check (Docker daemon required; duration depends on build cache):

```bash
python scripts/docker_smoke.py --skip-mcp
```

## 7. Entry Points

- Project overview and quick start: [README.md](README.md)
- REST API: [docs/api-spec.md](docs/api-spec.md)
- MCP tools: [docs/mcp.md](docs/mcp.md)
- Docker and deployment: [docs/docker.md](docs/docker.md), [deploy/README.md](deploy/README.md)
- Reproducible evaluation report: [reports/BENCHMARK.md](reports/BENCHMARK.md)
- Chinese Case Study: [CASE-STUDY.md](CASE-STUDY.md)
