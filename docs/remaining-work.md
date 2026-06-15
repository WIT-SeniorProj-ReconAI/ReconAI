# ReconAI — Remaining Work / Status Against the Design Document

**What is built, what still needs to be done, and where the implementation has drifted
from the design.** Section references (§) point at _ReconAI: A Design Document_ (May 26,
2026). Tables (T1–T4) reference that document's tables.

_Last updated: 2026-06-12. Team: Amin Mohamed, Thomas Neruda, Anagkishan Venkat (WIT)._

---

## 1. Snapshot

| Design area | Section | Status |
| --- | --- | --- |
| Scanning engine — recon core, normalized schema | §2, §4.1 | ✅ Done (9 modules; incremental persistence + progress) |
| Scan queue + web UI (register target, queue scan, view raw output) | §2 | ✅ Done |
| LLM analysis layer — report + CVE validation | §2, §4 | ✅ Done (auto-triggered, live-streamed, persisted) |
| CVE enrichment — NVD + KEV | §2, T1 | 🟡 NVD + CISA KEV done; Exploit-DB missing |
| Authentication + target-ownership authorization | §2, T2 | ⬜ Not started |
| Report generator (web + PDF) | §2, §7 | ⬜ Not started |
| Data model — persist findings/reports/cve_cache | §6 | 🟡 Analyses persisted (finding/report); cve_cache wired |
| Deployment (AWS/Azure), CI/CD | §5.2, §8 | ⬜ Not started |
| Testing/evaluation vs. ground truth | §7, §8 | 🟡 Unit fixtures only |
| Finalize (docs, video, poster) | §8 | ⬜ Not started |

**Where we are on the calendar (T4):** Phase 3 — LLM Integration (Jun 9–23), with the
**midterm Jun 15–16**. Phase 2 (Scanning Engine) is delivered; Phase 4 (Report Generation)
starts Jun 23.

---

## 2. What is already built

- **Scanning engine** (`backend/app/scanning/`, §2 "Scanning Engine", §4) — modular
  `ScanModule` pipeline emitting the §4.1 normalized finding schema. 9 modules: `port_scan`,
  `dns`, `subdomain` (crt.sh), `email_security` (SPF/DMARC/DKIM), `web_fingerprint`,
  `web_vuln`, `tls`, `ssh`, `smb`. Module results are persisted **incrementally** with live
  `modules_done`/`modules_total` progress. Worker queue uses Postgres `FOR UPDATE SKIP
  LOCKED` exactly as decided in T2.
- **Scan queue API + UI** — register a target, queue a scan, watch a progress bar, and view
  raw per-module output as it streams in.
- **LLM analysis** (`backend/app/analysis/`) — turns a scan's findings into a structured
  report (summary, severity-ranked findings, remediations, CVEs, attack chains) and
  implements the **§4 CVE-validation loop**: every model-cited CVE is re-checked against the
  NVD, so a fabricated id is flagged (the highest-priority correctness guarantee in T2/§9).
  It **auto-runs when a scan completes** (worker backstop), **streams live** to the UI over
  SSE, and **persists** the report + finding rows. CVE lookups are cached via `cve_cache`,
  enriched with the **CISA KEV** signal, and each run records token usage + USD cost.

---

## 3. Deviations from the design to reconcile

These are places where the code diverges from a **finalized** decision in the design doc.
Each needs either a code change or a documented design amendment.

- [x] **LLM provider — decided: OpenRouter.** T2 originally finalized **Anthropic Claude**
      via `anthropic-sdk-python`; the team has standardized on **OpenRouter** (OpenAI-compat,
      one API for many models) as the gateway. Amend §5/T2 to record this.
      _(`backend/app/analysis/openrouter.py`, `app/analysis/catalog.py`.)_
- [ ] **CVE enrichment scope.** §2/T1 specify NVD **+ CISA KEV** **+ Exploit-DB via
      searchsploit**. NVD and **CISA KEV are done** (`backend/app/analysis/kev.py`); only
      **Exploit-DB** remains. _(`backend/app/analysis/cve.py`.)_
- [ ] **CI/CD platform.** T1/T2 specify **GitLab + GitLab CI**; the repo lives on
      **GitHub** (`WIT-SeniorProj-ReconAI`). Update the doc or the plan, and stand up CI on
      whichever is chosen.
- [ ] **Host discovery.** §2/T1 call for **scapy** (ICMP/ARP/TCP-SYN probes) alongside
      nmap. Current discovery is nmap-only — confirm whether scapy probing is still in scope.
- [x] **Model ids verified.** The `MODEL_OPTIONS` ids in `app/analysis/catalog.py` resolve
      against the configured OpenRouter key; default is `deepseek/deepseek-v4-flash`.

---

## 4. Remaining work by phase

### 4.1 Phase 3 — LLM Integration (current, due Jun 23; midterm Jun 15–16)

- [x] **Persist analyses.** The LLM output is written to the §6 `finding` table (and a
      `report` row) per run — `backend/app/analysis/persist.py`.
- [x] **Wire CVE lookups through the `cve_cache` table** (§6). `cve.py` now reads/writes
      `cve_cache`, so verified CVEs persist across restarts and workers (§9 cost control).
- [x] **CISA KEV enrichment** — `backend/app/analysis/kev.py`; surfaced as `CveCheck.in_kev`
      + a KEV badge. **Exploit-DB still pending** (§3 above).
- [ ] **Attack-chain reasoning across findings** — present in the prompt; validate quality
      against the §7 ranking goal on Metasploitable 2 / DVWA.
- [x] **Cost tracking per scan** (§9). OpenRouter usage accounting records token counts +
      USD cost per analysis (`AnalyzeResponse.cost_usd`), persisted and shown in the UI.
- [x] **Provider/model decision** locked in: **OpenRouter**, default `deepseek-v4-flash`.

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

### 4.4 Scan modules (§2 carry-over)

- [x] `subdomain` enumeration — passive **crt.sh** certificate transparency (no subfinder
      dependency).
- [x] `email_security` — SPF/DMARC/DKIM posture (DNS TXT).
- [x] `ssh` and `smb` — nmap NSE audits, gated on the discovered port.
- [ ] `osint` (**Shodan**, optional) — **deferred on cost**; not dropped.

### 4.5 Phase 5 — Frontend & Database (parallel, Anagkishan)

- [x] Render the structured report in the UI — summary, severity-ranked findings, CVE ✓/✗
      NVD + ⚡ KEV badges, attack chains, live token streaming. (PDF export still pending,
      Phase 4.)
- [ ] Scan **history**: stable report URLs (§7 persistence goal). Past scans are listable and
      analyses are persisted; permalinks/export remain.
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
| End-to-end: target in → prioritized report out | 🟡 Scan + auto analysis + persistence done; PDF report gen missing |
| Scan accuracy matches Nmap baseline | ✅ Engine built; ⬜ needs formal eval |
| CVE correlations real, never fabricated | 🟡 §4 validation loop built (NVD + KEV); needs eval set |
| Findings correctly prioritized | 🟡 Prompted; ⬜ unvalidated vs. Metasploitable/DVWA |
| Plain-English explanation + remediation each | ✅ In schema/prompt; ⬜ needs review |
| Web **and** PDF report output | 🟡 Web report rendered in UI; PDF not started (Phase 4) |
| Historical scans persistent & retrievable | 🟡 Analyses persisted (finding/report); stable URLs/export pending |
| Hands-off pipeline | ✅ Scan auto-triggers analysis on completion (worker backstop) |

---

## 6. Suggested near-term order (to protect the midterm + Phase 4)

_Done: provider/model decision, persist analyses, `cve_cache`, CISA KEV, cost tracking,
incremental scanning + progress, auto/streamed analysis, and the `subdomain`/`email_security`/
`ssh`/`smb` modules._ Next:

1. **Report generation** (§4.2) — Jinja2 → web + PDF (WeasyPrint); stable report URLs/export.
2. **Auth + `auth_proof` enforcement** (§4.3) — required before any non-lab use.
3. **Exploit-DB enrichment** + **attack-chain eval** on Metasploitable 2 / DVWA (§4.1).
4. Deployment → evaluation → finalize (§4.6–4.8).
