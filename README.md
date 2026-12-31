# TraceNet AI

**Digital Forensics, Cyber Threat Intelligence & Incident Investigation Platform**

TraceNet AI transforms heterogeneous digital evidence—authentication logs, structured JSON/NDJSON events, CSV exports, and Syslog streams—into correlated, explainable investigative intelligence inside an Obsidian & Gold telemetry workspace.

---

## Key Features

- **Stateless Auth & RBAC:** Spring Security JWT authentication (BCrypt cost 12), role-based access control (`ROLE_ADMIN`, `ROLE_LEAD_INVESTIGATOR`, `ROLE_INVESTIGATOR`, `ROLE_AUDITOR`), and tamper-evident audit logging (`audit_logs`).
- **Investigation Workspaces:** Isolated multi-case management with sequential reference codes (`CASE-YYYY-XXXX`), member assignment, `@PreAuthorize` access guards (`InvestigationAccessEvaluator`), and a live dashboard summary.
- **Immutable CAS Evidence Vault:** Streaming SHA-256 Content-Addressable Storage (`<casRoot>/<sha256[0..2]>/<sha256[2..4]>/<sha256>`) with staging temp files, `ATOMIC_MOVE`, symlink and path-traversal rejection, cross-platform read-only enforcement, duplicate rejection (`HTTP 409`), target-specific rolling upload leases (`upload_leases`), and storage reconciliation (`EvidenceStorageReconciliationService`).
- **Durable Background Job Queue:** PostgreSQL-backed `processing_jobs` queue with `SELECT ... FOR UPDATE SKIP LOCKED` atomic claiming (plus an H2-compatible local/test fallback), worker heartbeats, exponential-backoff retries, and stalled-job reaping.
- **4 Forensic Log Parsers & Stable Fingerprints:**
  - `CsvLogParser` (RFC-4180 quoted fields, header detection)
  - `JsonNdjsonLogParser` (flexible field aliasing, full attribute preservation)
  - `SyslogRfc5424Parser` (priority/severity decoding, IP extraction)
  - `LinuxAuthLogParser` (SSH failed/accepted, invalid user, sudo, PAM sessions)
  - Deterministic SHA-256 `event_fingerprint` per event for idempotent reprocessing.
- **Entity Extraction & Deterministic Correlation:** Canonicalization/defanging (`EntityNormalizer`), structured + regex IOC extraction (`IP_ADDRESS`, `DOMAIN`, `USER_ACCOUNT`, `HOSTNAME`, `EMAIL_ADDRESS`, `FILE_HASH`, `URL`), non-destructive cross-sensor `event_observation_groups`, and 4 MVP correlation rules:
  - `R-AUTH-001` (`BRUTE_FORCE_TARGET`) — Repeated auth failures from a source IP within 5 minutes
  - `R-AUTH-002` (`LOGIN_AFTER_FAILURE`) — Successful login following prior failures within 15 minutes
  - `R-NET-001` (`COMMUNICATED_WITH` / `QUERIED_DOMAIN`) — Direct network/domain communication
  - `R-PIVOT-001` (`PIVOTED_TO`) — Post-auth outbound pivot to another internal target within 30 minutes
- **Interactive Attack Graph & Virtualized Timeline:**
  - **Cytoscape.js** canvas with `fCoSE` & `Dagre` layouts, entity/relationship/rule/confidence filters, top-150 risk/degree pruning, side inspector, and 1-hop neighbor expansion.
  - **Recharts** adaptive temporal density histogram, extracted milestones strip, and **TanStack Virtual** chronological event feed with raw-log detail modals.
- **MITRE ATT&CK Mapping & Explainable Risk Scoring (0–100):**
  - Incident-scoped scores with per-rule contribution caps (`R-AUTH-001` capped at `45.0` `MEDIUM`), logarithmic duplicate damping over distinct `event_observation_groups`, strict 4-node causal pivot bonus (`+15.0`), and max-dominant damped case aggregation.
  - Interactive MITRE ATT&CK matrix navigator (`T1110`, `T1078`, `T1021`, `T1071`) and alert triage workflow (`OPEN`, `ACKNOWLEDGED`, `RESOLVED`, `DISMISSED`) with auditable `scoreBreakdown` JSON.
- **Scoped RAG AI Copilot & Citation Validation:** Provider-agnostic `LlmClient` backed by Gemini (`RestClient`) with an offline deterministic grounded responder when no API key is configured. Every inline `[event:UUID]`, `[entity:UUID]`, and `[alert:UUID]` citation is verified against the current investigation; unverified or foreign UUIDs are stripped and flagged.
- **Forensic PDF Reports:** XML-escaped XHTML reports rendered via Flying Saucer + OpenPDF (`EXECUTIVE_SUMMARY` / `FULL_FORENSIC`) with embedded risk/MITRE/entity/relationship tables, stored SHA-256 integrity checksums, and authenticated PDF download returning `X-Content-SHA256`.

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Java 21 LTS (`--release 21`), Spring Boot `3.4.3`, Spring Security `6.4.3` (Stateless JWT), Spring Data JPA, Hibernate, Flyway (`V1`–`V6`), Maven Wrapper `3.9.9` |
| **Database** | PostgreSQL `18` (`docker-compose.dev.yml` / prod) · H2 in PostgreSQL mode (`local` / `test`) |
| **Frontend** | React `19.3.1`, TypeScript `5.7.2` (`strict`), Vite `8.3.8`, Tailwind CSS `3.4.17` (Obsidian & Gold tokens), TanStack Query `5.66.0`, TanStack Virtual `3.13.0`, Zustand `5.0.3`, Axios, Lucide React |
| **Visualization** | Cytoscape.js `3.30.4` (`cytoscape-fcose`, `cytoscape-dagre`), Recharts `2.15.1` |
| **PDF & AI** | Flying Saucer `9.9.0` + OpenPDF `2.0.3`, Spring `RestClient` (Gemini API + grounded offline fallback) |

---

## Quick Start (Local H2 Mode)

No external database or API key is required for local evaluation.

### 1. Start the Backend (`http://localhost:8080`)
```powershell
$env:TRACENET_DEV_ADMIN_PASSWORD = "DemoAdmin2026!"
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=local"
```
> When `TRACENET_DEV_ADMIN_PASSWORD` (≥12 chars) is set, an initial `admin` (`ROLE_ADMIN`) account is seeded automatically. You can also register an investigator at `/register`.

### 2. Start the Frontend (`http://localhost:5173`)
```powershell
cd frontend
npm install
npm run dev
```
The Vite dev server proxies `/api` requests to `http://localhost:8080`.

---

## PostgreSQL Dev & Production Setup

### Docker Compose (Dev Database)
```powershell
docker compose -f docker-compose.dev.yml up -d
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=dev"
```

### Production Environment Variables (`application-prod.yml`)
| Variable | Required | Description |
| --- | --- | --- |
| `SPRING_DATASOURCE_URL` | Yes | PostgreSQL JDBC URL (e.g., `jdbc:postgresql://db:5432/tracenet_db`) |
| `SPRING_DATASOURCE_USERNAME` | Yes | Database username |
| `SPRING_DATASOURCE_PASSWORD` | Yes | Database password |
| `TRACENET_JWT_SECRET` | Yes | Base64-encoded HMAC secret (no hardcoded fallback in `prod`) |
| `TRACENET_JWT_EXPIRATION_MS` | No | Token TTL in ms (default: `86400000`) |
| `TRACENET_CAS_ROOT` | No | Evidence CAS vault directory (default: `/var/lib/tracenet/evidence_storage`) |
| `TRACENET_REPORTS_ROOT` | No | Generated PDF reports directory (default: `/var/lib/tracenet/reports`) |
| `GEMINI_API_KEY` | No | Gemini API key; if omitted, uses deterministic offline grounded responder |
| `GEMINI_MODEL` | No | Gemini model ID (default: `gemini-2.0-flash`) |

---

## Repository Structure

```text
TraceNet-AI/
├── docker-compose.dev.yml          # PostgreSQL 18 Alpine dev container
├── mvnw / mvnw.cmd / .mvn/         # Maven Wrapper 3.9.9
├── pom.xml                         # Spring Boot 3.4.3 backend build
├── src/
│   ├── main/
│   │   ├── java/com/tracenet/
│   │   │   ├── api/                # REST controllers & DTOs (auth, dashboard, investigation, evidence, event, entity, graph, timeline, threat, ai, report)
│   │   │   ├── auth/               # SecurityConfig, JWT provider/filter, InvestigationAccessEvaluator
│   │   │   ├── config/             # SchedulingConfig
│   │   │   ├── domain/             # JPA entities, enums, repositories (user, audit, investigation, evidence, event, entity, relationship, alert, ai, report)
│   │   │   └── service/            # Core services (storage, job, parser, evidence, analysis, graph, timeline, threat, ai, report)
│   │   └── resources/
│   │       ├── application*.yml    # default, dev, local, prod profiles
│   │       └── db/migration/       # Flyway V1–V6 SQL migrations
│   └── test/                       # Unit & service tests
└── frontend/
    ├── vite.config.ts              # Dev proxy + vendor chunk splitting
    ├── tailwind.config.js          # Obsidian & Gold design tokens
    └── src/
        ├── api/                    # Axios API clients
        ├── components/             # Layout, common (ErrorBoundary), evidence, entity, graph, timeline, threat, ai, report
        ├── pages/                  # Login, Register, Dashboard, Investigations, Workspace
        ├── stores/                 # Zustand auth store
        └── types/                  # Strict TypeScript DTO contracts
```

---

## Testing & Verification

### Backend
```powershell
.\mvnw.cmd test
```
Runs 36 unit/service tests covering JWT auth, access isolation, investigation CRUD, CAS storage hashing/deduplication/traversal rejection, all 4 log parsers, entity extraction & normalization, all 4 correlation rules, graph pruning/expansion, timeline density buckets/milestones, risk caps/logarithmic damping/pivot bonus, alert triage, citation validation, and PDF generation with SHA-256 verification.

### Frontend
```powershell
cd frontend
npm run type-check
npm run build
```

---

## Author

**Ayushi Kesarwani** — [github.com/ayu-savi/TraceNet-AI](https://github.com/ayu-savi/TraceNet-AI)
