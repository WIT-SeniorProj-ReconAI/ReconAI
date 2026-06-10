# ReconAI — Remaining Work / Status Against the Design Document

**What is built, what still needs to be done, and where the implementation has drifted
from the design.** Section references (§) point at _ReconAI: A Design Document_ (May 26,
2026). Tables (T1–T4) reference that document's tables.

_Last updated: 2026-06-10. Team: Amin Mohamed, Thomas Neruda, Anagkishan Venkat (WIT)._

---

## 1. Snapshot

| Design area | Section | Status |
| --- | --- | --- |
| Scanning engine — recon core, normalized schema | §2, §4.1 | ✅ Done (12 modules) |
| Scan queue + web UI (register target, queue scan, view raw output) | §2 | ✅ Done |
| LLM analysis layer — report + CVE validation | §2, §4 | 🟡 **PoC** on branch `feat/ai-analysis` |
| CVE enrichment — NVD | §2, T1 | 🟡 NVD only (KEV + Exploit-DB missing) |
| Authentication + target-ownership authorization | §2, T2 | ⬜ Not started |
| Report generator (web + PDF) | §2, §7 | ⬜ Not started |
| Data model — persist findings/reports/cve_cache | §6 | 🟡 Tables exist; analysis not persisted |
| Deployment (AWS/Azure), CI/CD | §5.2, §8 | ⬜ Not started |
| Testing/evaluation vs. ground truth | §7, §8 | 🟡 Unit fixtures only |
| Finalize (docs, video, poster) | §8 | ⬜ Not started |

**Where we are on the calendar (T4):** Phase 3 — LLM Integration (Jun 9–23), with the
**midterm Jun 15–16**. Phase 2 (Scanning Engine) is delivered; Phase 4 (Report Generation)
starts Jun 23.

---

## 2. What is already built

- **Scanning engine** (`backend/app/scanning/`, §2 "Scanning Engine", §4) — modular
  `ScanModule` pipeline emitting the §4.1 normalized finding schema. 12 modules:
  `port_scan`, `service_enum`, `dns`, `dns_email`, `whois`, `crt`, `web_fingerprint`,
  `wafw00f`, `web_vuln`, `tls` (sslyze), `ssh`, `smb`. Worker queue uses Postgres
  `FOR UPDATE SKIP LOCKED` exactly as decided in T2.
- **Scan queue API + UI** — register a target, queue a scan, view raw per-module output.
- **LLM analysis PoC** (`backend/app/analysis/`, branch `feat/ai-analysis`) — turns a
  scan's findings into a structured report (summary, severity-ranked findings,
  remediations, CVEs, attack chains) and implements the **§4 CVE-validation loop**: every
  model-cited CVE is re-checked against the NVD, so a fabricated id is flagged (the
  highest-priority correctness guarantee in T2/§9).

---

## 3. Deviations from the design to reconcile

These are places where the code diverges from a **finalized** decision in the design doc.
Each needs either a code change or a documented design amendment.

- [ ] **LLM provider.** T2 finalizes **Anthropic Claude (Sonnet tier)** via
      `anthropic-sdk-python`. The PoC instead routes through **OpenRouter** (OpenAI-compat)
      with a multi-model menu — good for comparison, but not the shipped decision. Decide:
      adopt Claude directly for the production path, or amend §5/T2 to record OpenRouter as
      the gateway. _(`backend/app/analysis/openrouter.py`, `app/api/analysis.py`.)_
- [ ] **CVE enrichment scope.** §2 and T1 specify NVD **+ CISA KEV** (exploit-in-the-wild
      signal, surfaced in ranking) **+ Exploit-DB via searchsploit** (public PoC). The PoC
      does **NVD only**. KEV and Exploit-DB are unbuilt. _(`backend/app/analysis/cve.py`.)_
- [ ] **CI/CD platform.** T1/T2 specify **GitLab + GitLab CI**; the repo lives on
      **GitHub** (`WIT-SeniorProj-ReconAI`). Update the doc or the plan, and stand up CI on
      whichever is chosen.
- [ ] **Host discovery.** §2/T1 call for **scapy** (ICMP/ARP/TCP-SYN probes) alongside
      nmap. Current discovery is nmap-only — confirm whether scapy probing is still in scope.
- [ ] **Unverified model ids.** `app/api/analysis.py:MODEL_OPTIONS` lists placeholder ids
      (e.g. `deepseek/deepseek-v4-pro`, `anthropic/claude-opus-4.8`); verify each resolves
      before the midterm demo, or this fails live.

---

## 4. Remaining work by phase

### 4.1 Phase 3 — LLM Integration (current, due Jun 23; midterm Jun 15–16)

- [ ] **Persist analyses.** Results are returned but never stored. Map the LLM output onto
      the §6 `finding` (LLM-enriched) table and write a row per run.
- [ ] **Wire CVE lookups through the `cve_cache` table** (§6). Today `cve.py` uses an
      in-process dict cache — lost on restart, not shared across workers; §9 names the local
      CVE cache as a cost-control measure.
- [ ] **Add CISA KEV + Exploit-DB enrichment** (§3 above).
- [ ] **Attack-chain reasoning across findings** — present in the prompt; validate quality
      against the §7 ranking goal on Metasploitable 2 / DVWA.
- [ ] **Cost tracking per scan** starts in Phase 3 (§9). `usage` is returned but not
      recorded or capped; batch per scan as the design specifies.
- [ ] **Provider/model decision** locked in (§3 above) and prompts tuned for it.

### 4.2 Phase 4 — Report Generation (Jun 23 – Jul 3)

- [ ] Build the report generator: **Jinja2 → web + PDF via WeasyPrint** (T1/T2), both from
      the same template so the outputs stay in sync.
- [ ] Populate the §6 `report` table; stable report URLs; export from the UI (§7).

### 4.3 Authentication & authorization (§2, T2 — currently a placeholder user)

- [ ] **JWT bearer auth** and user management. The API runs as a single placeholder user
      (`backend/app/api/deps.get_default_user`) — the seam to replace.
- [ ] **Per-target ownership checks** before any job is enqueued (§2).
- [ ] **`auth_proof` enforcement** at target registration; log every scan with submitter +
      authorization proof (§9 misuse mitigation). This is the core legal/safety control.

### 4.4 Remaining scan modules (§2 carry-over)

- [ ] `subdomain` enumeration (**subfinder** — cert-transparency + passive DNS).
- [ ] `osint` (**Shodan**, optional, when API key configured).

### 4.5 Phase 5 — Frontend & Database (parallel, Anagkishan)

- [ ] Render the structured report in the UI (summary, findings, CVE ✓/✗ NVD badges,
      attack chains, web + PDF) — beyond today's raw-JSON view.
- [ ] Scan **history**: listable past scans, stable report URLs (§7 persistence goal).
- [ ] Confirm Alembic migrations cover all seven §6 tables; target registration UI with
      `auth_proof` capture.

### 4.6 Phase 6 — Deployment (Jul 7)

- [ ] **Resolve §5.2 open decision: AWS vs Azure** (cost comparison; Azure currently
      leading). Provision and wire the full pipeline.
- [ ] CI/CD (§3 above); secrets management for `OPENROUTER_API_KEY`/Claude key,
      `NVD_API_KEY`, DB creds. Worker image needs `NET_RAW` + scanner toolchain.
- [ ] **Network restrictions** (§9): keep scan traffic inside the target VPC, never the
      public internet; validate early in Phase 6.

### 4.7 Phase 7 — Testing & Evaluation (Jul 7 – 14)

- [ ] Stand up the §7/T1 validation targets: **Metasploitable 2** and **DVWA** (compose
      currently has Juice Shop + a TLS target only).
- [ ] Demonstrate each **must-have goal (T3)**: scan accuracy matches Nmap baseline; zero
      fabricated CVEs across the eval set; top-ranked findings match known-vulnerable
      services; one-paragraph explanation + concrete remediation per finding; web + PDF
      export; persistent/retrievable scans; hands-off end-to-end run.
- [ ] Integration + e2e tests; current tests are fixture-driven units only.

### 4.8 Phase 8 — Finalize (to Aug 4)

- [ ] Final documentation + README; abstract, 1–2 min video, poster, final presentation.

---

## 5. Must-have goals — current standing (T3)

| Goal | Standing |
| --- | --- |
| End-to-end: target in → prioritized report out | 🟡 Scan + analysis exist; report gen + persistence missing |
| Scan accuracy matches Nmap baseline | ✅ Engine built; ⬜ needs formal eval |
| CVE correlations real, never fabricated | 🟡 §4 validation loop built (NVD); needs eval set |
| Findings correctly prioritized | 🟡 Prompted; ⬜ unvalidated vs. Metasploitable/DVWA |
| Plain-English explanation + remediation each | ✅ In schema/prompt; ⬜ needs review |
| Web **and** PDF report output | ⬜ Not started (Phase 4) |
| Historical scans persistent & retrievable | ⬜ Analyses not persisted |
| Hands-off pipeline | 🟡 Scan→analysis manual-triggered; no auto report |

---

## 6. Suggested near-term order (to protect the midterm + Phase 4)

1. **Verify model ids + lock the provider decision** (§3) — unblocks a working demo.
2. **Persist analyses + wire `cve_cache`** (§4.1) — prerequisite for reports and the
   persistence goal.
3. **KEV + Exploit-DB enrichment** (§3/§4.1) — closes the §2 enrichment gap.
4. **Report generation** (§4.2).
5. **Auth + `auth_proof` enforcement** (§4.3) — required before any non-lab use.
6. Remaining modules → deployment → evaluation → finalize (§4.4–4.8).
