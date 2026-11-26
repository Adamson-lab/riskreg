# 24. Cloud risk register automation

Scanners produce **findings**. Leadership manages **risks**. `riskreg` is the controlled path between them: it reads AWS, Azure and Google Cloud finding exports, groups them into business risks, scores them with visible arithmetic, enforces deadlines and exceptions, and keeps a tamper-evident history.

Its central rule: **a risk closes only on positive evidence.** A missing file, a muted alert or an archived record never closes one.

It runs offline on **synthetic sample data**. No cloud account or credentials are needed.

**Contents:** [Quick start](#quick-start) · [Architecture atlas](#architecture-atlas) · [Hands-on labs](#hands-on-labs) · [Use your own exports](#use-your-own-exports) · [Reference](#reference) · [Limits](#limits) · [Sources](#sources)

## Quick start

In PowerShell, from the folder that contains `riskreg.py`:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
```

On macOS or Linux, use `python3 -m venv .venv` and `. .venv/bin/activate` instead. If PowerShell blocks the activation script, skip activation and replace `python` with `.venv\Scripts\python.exe` in every command.

## Architecture atlas

These views were drawn for this design. **Solid lines are implemented. Dashed lines are a proposed enterprise extension that is not built.**

| # | View | Question |
|---|---|---|
| 1 | Evidence-to-decision map | Where does this sit? |
| 2 | Trust boundaries | What is trusted, and where can it go wrong? |
| 3 | Commit pipeline | When is anything written? |
| 4 | Evidence semantics lattice | What does each cloud status really prove? |
| 5 | Many-to-one rollup | How do findings become a risk? |
| 6 | Glass-box scoring | Where does a score come from? |
| 7 | Risk lifecycle | How does status change? |
| 8 | Exception airlock | What must an acceptance survive? |
| 9 | Deadline ratchet | Can a deadline slide? |
| 10 | Flight recorder | What happened over 36 days? |
| 11 | Heatmap | What does the board see? |
| 12 | Hash-chained history | What can tampering evade? |
| 13 | Accountability swimlane | Who does what? |
| 14 | Data model | What is stored? |
| 15 | Enterprise target | What is still needed at scale? |

### 1. Evidence-to-decision map

```mermaid
flowchart LR
  subgraph src["Evidence: exported JSON files"]
    A["AWS<br/>ASFF findings"]
    Z["Azure<br/>assessments"]
    G["Google Cloud<br/>SCC findings"]
  end
  subgraph core["riskreg: implemented"]
    N["Strict adapters"] --> M["Scenario mapping"] --> S["Scoring"] --> L["Lifecycle<br/>and exceptions"]
    L --> R[("register.json<br/>state + history")]
  end
  subgraph gov["Governance inputs in Git"]
    C["catalog.yaml"]
    SC["scopes.yaml"]
    P["policy.yaml"]
    E["exceptions.yaml"]
  end
  subgraph out["Decisions"]
    T["list / explain"]
    GA{"gate"}
    CSV["register.csv"]
    H["heatmap.svg"]
  end
  A & Z & G --> N
  C --> M
  SC --> S
  P --> S
  P --> L
  E --> L
  R --> T & GA & CSV & H
```

### 2. Trust boundaries

```mermaid
flowchart TB
  subgraph b1["Boundary 1: external data"]
    X["Export files<br/>titles and resource IDs are untrusted text"]
  end
  subgraph b2["Boundary 2: reviewed configuration"]
    Y["YAML policy, mappings, exceptions"]
  end
  subgraph b3["Boundary 3: processing"]
    V["Check required fields and known values"]
    W["Compute new register in memory"]
  end
  subgraph b4["Boundary 4: outputs"]
    F[("Register")]
    O["CSV: neutralise formulas<br/>SVG: escape text"]
  end
  K["Head hash stored somewhere<br/>the register writer cannot change"]
  X --> V --> W --> F --> O
  Y --> W
  F -. "you copy it out" .-> K
  classDef proposed stroke-dasharray:6 4;
  class K proposed;
```

The tool **cannot** prove who wrote an export or an `approved_by` value. Use protected branches, required code-owner review and trusted export jobs.

### 3. Commit pipeline

```mermaid
sequenceDiagram
  autonumber
  participant U as Operator or CI
  participant I as ingest
  participant D as Export folder
  participant R as Register file
  U->>I: snapshot, as-of date
  I->>R: load
  I->>I: verify history and state
  I->>D: read and validate every file present
  alt any invalid record or next-page token
    I-->>U: exit 2, register untouched
  else all valid
    I->>I: merge, map, score, apply exceptions
    I->>I: append events and commit hash
    I->>R: write temp file, then replace
    I-->>U: summary, exit 0
  end
```

### 4. Evidence semantics lattice

This is where careless automation creates false assurance.

```mermaid
flowchart LR
  A1["AWS: Compliance PASSED"] --> RES["RESOLVED<br/>can close"]
  Z1["Azure: Healthy"] --> RES
  G1["GCP: INACTIVE"] --> RES
  A5["AWS: no Compliance +<br/>Workflow RESOLVED"] --> RES
  A2["AWS: FAILED, even if<br/>Workflow says RESOLVED"] --> OPEN["OPEN<br/>counts in score"]
  Z2["Azure: Unhealthy"] --> OPEN
  G2["GCP: ACTIVE"] --> OPEN
  A3["AWS: SUPPRESSED, not PASSED"] --> SUP["SUPPRESSED<br/>still counts"]
  G3["GCP: ACTIVE + MUTED"] --> SUP
  A4["AWS: ARCHIVED, WARNING,<br/>NOT_AVAILABLE"] --> UNK["UNKNOWN<br/>blocks closure"]
  Z3["Azure: NotApplicable"] --> UNK
  MISS["Finding absent<br/>from a new export"] --> KEEP["Previous state kept<br/>later flagged STALE"]
```

AWS precedence is: ARCHIVED, then PASSED, then SUPPRESSED, then WARNING or NOT_AVAILABLE. `Workflow=RESOLVED` without a Compliance block is a weaker, human-entered signal. Tighten that row if your assurance policy requires scanner proof.

### 5. Many-to-one rollup

One risk is one **scenario in one business unit**. Three alerts become one accountable item.

```mermaid
flowchart LR
  F1["AWS S3 finding<br/>CRITICAL"] --> K
  F2["Azure storage assessment<br/>High"] --> K
  F3["GCP bucket finding<br/>HIGH"] --> K
  K{"catalog: public-data<br/>scopes: payments"} --> RK["RSK-35EC06AF<br/>Public exposure of stored data<br/>owner: payments-director"]
  U1["Unrecognised control"] --> Q["Kept in findings<br/>gate: UNMAPPED"]
  U2["Unknown account or project"] --> W["UNASSIGNED risk if mapped<br/>impact 5, exposed<br/>gate: UNOWNED"]
```

### 6. Glass-box scoring

```mermaid
flowchart TB
  SEV["Worst severity<br/>base 1 to 4"] --> SUM(("+"))
  EXP["Any affected scope<br/>internet exposed: +1"] --> SUM
  BR["3 or more distinct<br/>resources: +1"] --> SUM
  SUM --> LK["Likelihood, cap 5"]
  CR["Highest scope criticality<br/>Impact 1 to 5"]
  LK --> AS["Assessed = L x I"]
  CR --> AS
  CC["Live compensating controls<br/>fewest across affected scopes, cap 2"] --> RL["Residual L, floor 1"]
  LK --> RL
  RL --> RS["Residual = residual L x I"]
  CR --> RS
  RS --> BAND["Critical 20+ · High 12+<br/>Medium 6+ · Low"]
  RS --> APP{"Above appetite 9?"}
```

These are **ordinal ranking scores**, not probabilities or money. "Assessed" means before compensating-control credit, and it already includes exposure. Findings with unknown state stay in the score.

### 7. Risk lifecycle

```mermaid
stateDiagram-v2
  [*] --> OPEN: live finding
  [*] --> VERIFY: only unknown evidence
  OPEN --> ACCEPTED: exception valid
  ACCEPTED --> OPEN: expired, worsened, new resource
  ACCEPTED --> VERIFY: only unknown remains
  ACCEPTED --> CLOSED: every finding resolved
  OPEN --> VERIFY: nothing live, something unknown
  OPEN --> CLOSED: every finding resolved
  VERIFY --> OPEN: live again
  VERIFY --> CLOSED: every finding resolved
  CLOSED --> OPEN: recurrence
  CLOSED --> VERIFY: evidence becomes unknown
```

Any unknown finding prevents ACCEPTED: if live findings also exist, the status is OPEN. `OVERDUE` is a flag, not a status. A CLOSED risk that comes back keeps its ID and gets a new open date and deadline.

### 8. Exception airlock

```mermaid
flowchart TB
  IN(["Exception request"]) --> A{"All fields<br/>present?"}
  A -- yes --> B{"Requester differs<br/>from approver?"}
  B -- yes --> C{"Approver allowed<br/>for this rating?"}
  C -- yes --> D{"Started and<br/>not expired?"}
  D -- yes --> E{"Duration within<br/>rating limit?"}
  E -- yes --> F{"Score within<br/>accepted maximum?"}
  F -- yes --> G{"Only accepted<br/>resources open?"}
  G -- yes --> H{"No unknown<br/>evidence?"}
  H -- yes --> OK(["ACCEPTED"])
  A & B & C & D & E & F & G & H -- no --> NO(["Stays unaccepted<br/>reason shown in explain"])
```

Risk, unit and resources must all match. Acceptance does not lower the score. It is re-evaluated at every ingest.

### 9. Deadline ratchet

```mermaid
flowchart TB
  N["Each ingest of an unclosed risk"] --> C["candidate = as-of + SLA days for current rating"]
  C --> Q{"Existing due date?"}
  Q -- no --> S["due = candidate"]
  Q -- yes --> M["due = earlier of existing and candidate"]
  S & M --> O{"as-of after due<br/>and not ACCEPTED?"}
  O -- yes --> OD["OVERDUE"]
  O -- no --> OKK["Within deadline or accepted"]
```

A lower score cannot buy more time. An exception pauses the overdue flag but leaves the original date in place.

### 10. Flight recorder (generated from a real replay)

![Three risks across four snapshots](docs/flight-recorder.svg)

### 11. Heatmap at day 20 (generated from a real replay)

![Residual risk heatmap](docs/heatmap-day20.svg)

### 12. Hash-chained history

```mermaid
flowchart LR
  Z["zeros"] --> E1["event 1<br/>hash H1"] --> E2["event 2<br/>prev H1, hash H2"] --> CM["COMMIT<br/>state hash<br/>hash Hn"]
  ST[("as-of + findings + risks")] --> CM
  CM -. "save externally" .-> AN["Trusted copy of Hn"]
  ATT["Casual edit"] --> D1["verify detects it"]
  ATT2["Edit + recompute all hashes"] --> D2["detected ONLY with<br/>trusted external head"]
  AN --> D2
  classDef proposed stroke-dasharray:6 4;
  class AN proposed;
```

This is tamper **evidence**, not tamper prevention. `--expect-head` is implemented; safely storing the head is your job.

### 13. Accountability swimlane

A suggested operating model. The tool does not send tickets or notifications.

```mermaid
sequenceDiagram
  participant S as Security engineering
  participant T as riskreg
  participant O as Risk owner
  participant A as Authorised approver
  S->>T: export and ingest
  T-->>S: unmapped, unowned, stale
  S->>S: fix mappings or exports
  T-->>O: ranked risk and due date
  alt remediate
    O->>O: fix the resource
    S->>T: ingest new scanner evidence
    T-->>O: CLOSED if all resolved
  else accept temporarily
    O->>A: request through pull request
    A->>S: approve in code review
    S->>T: ingest with exception
    T-->>O: ACCEPTED or refusal reason
  end
```

### 14. Data model

```mermaid
erDiagram
  REGISTER ||--o{ FINDING : keeps
  REGISTER ||--o{ RISK : keeps
  REGISTER ||--o{ EVENT : records
  RISK ||--|{ FINDING : groups
  RISK ||--o{ EVENT : has
  FINDING {
    string cloud
    string control
    string scope
    string state
    string observed
    string last_seen
  }
  RISK {
    string id
    string business_unit
    string owner
    string status
    string due
    boolean overdue
  }
  EVENT {
    int seq
    string event
    string prev
    string hash
  }
```

COMMIT events belong to the register as a whole. Unmapped findings belong to no risk.

### 15. Enterprise target (proposed)

```mermaid
flowchart LR
  subgraph clouds["Cloud organisations"]
    CS["Native security services"]
  end
  EXP["Authenticated collectors<br/>pagination + completeness manifest"]
  Q["Durable queue"]
  ENG["riskreg rules"]
  DB[("Transactional database<br/>concurrent writers")]
  WORM[("Write-once store<br/>head hashes + raw evidence")]
  IDP["Identity provider<br/>verified approvals"]
  ITSM["Ticketing"]
  GRC["GRC / ERM reporting"]
  CS -.-> EXP -.-> Q -.-> ENG -.-> DB
  EXP -.-> WORM
  DB -.-> WORM
  IDP -.-> ENG
  DB -.-> ITSM
  DB -.-> GRC
  classDef proposed stroke-dasharray:6 4;
  class EXP,Q,DB,WORM,IDP,ITSM,GRC proposed;
```

## Hands-on labs

You play the risk engineer across a month of incidents. **Run the labs in order** from the project folder. Each command is in its own block so you can copy it. The commands use plain `python` and need no Linux tools. Exit code `1` is often the **correct** result. In PowerShell, `echo $LASTEXITCODE` shows it.

| Lab | Mission |
|---|---|
| 1 | Build your first register |
| 2 | Defend a score |
| 3 | Catch false assurance |
| 4 | Expose a recurrence and a missed deadline |
| 5 | Break an accepted risk |
| 6 | Reject self-approval |
| 7 | Watch an exception expire |
| 8 | Stop unmapped, unowned and corrupt data |
| 9 | Run a what-if on a compensating control |
| 10 | Attack the audit history |
| 11 | Produce the board pack |

### Lab 1: Build your first register

```powershell
python riskreg.py reset
```

Expected (exit 0):

```text
register reset
```

```powershell
python riskreg.py ingest data/day01 --as-of 2026-10-01
```

Expected (exit 0):

```text
ingested 5 finding rows as of 2026-10-01: 3 risks, 4 new history events
```

```powershell
python riskreg.py list
```

Expected (exit 0):

```text
ID           UNIT       STATUS   RATING   RES DUE        FLAGS     TITLE
RSK-35EC06AF payments   OPEN     Critical  25 2026-10-08 -         Public exposure of stored data
RSK-437BDB3B platform   OPEN     High      16 2026-10-31 -         Remote administration open to the internet
RSK-E9218FDD analytics  OPEN     Medium     9 2026-12-30 -         Privileged account takeover
```

**Question:** there are five finding rows. Why only three risks?

### Lab 2: Defend a score

```powershell
python riskreg.py explain RSK-35EC06AF
```

Expected (exit 0):

```text
RSK-35EC06AF  Public exposure of stored data  [payments]
status      OPEN (owner: payments-director)
likelihood  min(5, severity CRITICAL=4 + exposed 1 + breadth 1) = 5
assessed    5 x impact 5 = 25
residual    max(1, 5 - controls 0) x 5 = 25 Critical
evidence    open resources=3 suppressed=0 unknown=0 stale=0
exception   none
  gcp   open       last_seen=2026-10-01 //storage.googleapis.com/sample-payments-dropbox
  aws   open       last_seen=2026-10-01 arn:aws:s3:::sample-payments-exports
  azure open       last_seen=2026-10-01 /subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg-sample/providers/microsoft.storage/storageaccounts/samplepayments
```

**Checkpoint:** say the arithmetic aloud as if to an auditor. Which input would you challenge, and who owns it?

### Lab 3: Catch false assurance

On day 8 the AWS alert is suppressed, the Google bucket is fixed and the analytics MFA check passes.

```powershell
python riskreg.py ingest data/day08 --as-of 2026-10-08
```

Expected (exit 0):

```text
ingested 5 finding rows as of 2026-10-08: 3 risks, 3 new history events
```

```powershell
python riskreg.py explain RSK-35EC06AF
```

Expected (exit 0):

```text
RSK-35EC06AF  Public exposure of stored data  [payments]
status      OPEN (owner: payments-director)
likelihood  min(5, severity CRITICAL=4 + exposed 1 + breadth 0) = 5
assessed    5 x impact 5 = 25
residual    max(1, 5 - controls 0) x 5 = 25 Critical
evidence    open resources=2 suppressed=1 unknown=0 stale=0
exception   none
  gcp   resolved   last_seen=2026-10-08 //storage.googleapis.com/sample-payments-dropbox
  aws   suppressed last_seen=2026-10-08 arn:aws:s3:::sample-payments-exports
  azure open       last_seen=2026-10-08 /subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg-sample/providers/microsoft.storage/storageaccounts/samplepayments
```

```powershell
python riskreg.py list
```

Expected (exit 0):

```text
ID           UNIT       STATUS   RATING   RES DUE        FLAGS     TITLE
RSK-35EC06AF payments   OPEN     Critical  25 2026-10-08 -         Public exposure of stored data
RSK-437BDB3B platform   ACCEPTED High      16 2026-10-31 -         Remote administration open to the internet
RSK-E9218FDD analytics  CLOSED   Medium     9 2026-12-30 -         Privileged account takeover
```

**Notice:** suppression did not reduce payments risk. Analytics closed on a PASSED check. Platform is ACCEPTED by the sample exception, with its score unchanged.

### Lab 4: Expose a recurrence and a missed deadline

The day 20 folder has **no Azure file**, and the MFA failure is back.

```powershell
python riskreg.py ingest data/day20 --as-of 2026-10-20
```

Expected (exit 0):

```text
ingested 2 finding rows as of 2026-10-20: 3 risks, 3 new history events
```

```powershell
python riskreg.py history
```

Expected (exit 0):

```text
  1 2026-10-01 RSK-437BDB3B OPENED    High residual=16
  2 2026-10-01 RSK-35EC06AF OPENED    Critical residual=25
  3 2026-10-01 RSK-E9218FDD OPENED    Medium residual=9
  5 2026-10-08 RSK-437BDB3B STATUS    OPEN -> ACCEPTED
  6 2026-10-08 RSK-E9218FDD STATUS    OPEN -> CLOSED
  8 2026-10-20 RSK-35EC06AF OVERDUE   due 2026-10-08
  9 2026-10-20 RSK-E9218FDD REOPENED  CLOSED -> OPEN
```

Gaps in the numbering are COMMIT events, which this view hides.

```powershell
python riskreg.py gate
```

Expected (exit 1):

```text
BREACH    RSK-35EC06AF payments: Critical overdue since 2026-10-08
GATE FAIL: 1 problem(s)
```

### Lab 5: Break an accepted risk

A second firewall opens SSH. The approval covered only the first.

```powershell
python riskreg.py ingest data/drill-new-resource --as-of 2026-10-21
```

Expected (exit 0):

```text
ingested 1 finding rows as of 2026-10-21: 3 risks, 2 new history events
```

```powershell
python riskreg.py explain RSK-437BDB3B
```

Expected (exit 0):

```text
RSK-437BDB3B  Remote administration open to the internet  [platform]
status      OPEN (owner: platform-director)
likelihood  min(5, severity HIGH=3 + exposed 1 + breadth 0) = 4
assessed    4 x impact 4 = 16
residual    max(1, 4 - controls 0) x 4 = 16 High
evidence    open resources=2 suppressed=0 unknown=0 stale=0
exception   new resources are affected that were never accepted
  gcp   open       last_seen=2026-10-21 //compute.googleapis.com/projects/sample-platform/global/firewalls/debug-ssh
  gcp   open       last_seen=2026-10-20 //compute.googleapis.com/projects/sample-platform/global/firewalls/vendor-ssh
```

### Lab 6: Reject self-approval

Use a separate register so your main timeline stays intact.

```powershell
python riskreg.py --register .lab/self.json reset
```

Expected (exit 0):

```text
register reset
```

```powershell
python riskreg.py --register .lab/self.json ingest data/day08 --as-of 2026-10-08 --exceptions config/exceptions-selfapproved.yaml
```

Expected (exit 0):

```text
ingested 5 finding rows as of 2026-10-08: 2 risks, 3 new history events
```

```powershell
python riskreg.py --register .lab/self.json explain RSK-437BDB3B
```

Expected (exit 0):

```text
RSK-437BDB3B  Remote administration open to the internet  [platform]
status      OPEN (owner: platform-director)
likelihood  min(5, severity HIGH=3 + exposed 1 + breadth 0) = 4
assessed    4 x impact 4 = 16
residual    max(1, 4 - controls 0) x 4 = 16 High
evidence    open resources=1 suppressed=0 unknown=0 stale=0
exception   requester cannot approve their own exception
  gcp   open       last_seen=2026-10-08 //compute.googleapis.com/projects/sample-platform/global/firewalls/vendor-ssh
```

### Lab 7: Watch an exception expire

```powershell
python riskreg.py ingest data/day36 --as-of 2026-11-05
```

Expected (exit 0):

```text
ingested 1 finding rows as of 2026-11-05: 3 risks, 2 new history events
```

```powershell
python riskreg.py list
```

Expected (exit 0):

```text
ID           UNIT       STATUS   RATING   RES DUE        FLAGS     TITLE
RSK-35EC06AF payments   OPEN     Critical  25 2026-10-08 OVERDUE   Public exposure of stored data
RSK-437BDB3B platform   OPEN     High      16 2026-10-31 OVERDUE   Remote administration open to the internet
RSK-E9218FDD analytics  OPEN     Medium     9 2027-01-18 -         Privileged account takeover
```

```powershell
python riskreg.py gate
```

Expected (exit 1):

```text
BREACH    RSK-35EC06AF payments: Critical overdue since 2026-10-08
STALE     RSK-35EC06AF payments: 2 finding(s) not re-observed
BREACH    RSK-437BDB3B platform: High overdue since 2026-10-31
STALE     RSK-437BDB3B platform: 1 finding(s) not re-observed
STALE     RSK-E9218FDD analytics: 1 finding(s) not re-observed
GATE FAIL: 5 problem(s)
```

**Notice:** day 36 contains one Google row. The other findings remain, and those not seen for more than 14 days are flagged STALE. A gate checks the register's own as-of date, so CI should also pass today's date. Here the register is two days old:

```powershell
python riskreg.py gate --today 2026-11-07
```

Expected (exit 1):

```text
OLDDATA   register is as of 2026-11-05, 2 day(s) before 2026-11-07
BREACH    RSK-35EC06AF payments: Critical overdue since 2026-10-08
STALE     RSK-35EC06AF payments: 2 finding(s) not re-observed
BREACH    RSK-437BDB3B platform: High overdue since 2026-10-31
STALE     RSK-437BDB3B platform: 1 finding(s) not re-observed
STALE     RSK-E9218FDD analytics: 1 finding(s) not re-observed
GATE FAIL: 6 problem(s)
```

### Lab 8: Stop unmapped, unowned and corrupt data

```powershell
python riskreg.py --register .lab/chaos.json reset
```

Expected (exit 0):

```text
register reset
```

```powershell
python riskreg.py --register .lab/chaos.json ingest data/drill-unmapped --as-of 2026-10-21
```

Expected (exit 0):

```text
ingested 2 finding rows as of 2026-10-21: 1 risks, 2 new history events
```

```powershell
python riskreg.py --register .lab/chaos.json gate
```

Expected (exit 1):

```text
UNMAPPED  gcp control 'BRAND_NEW_DETECTOR' has no risk scenario
UNOWNED   RSK-3C05397E Public exposure of stored data
GATE FAIL: 2 problem(s)
```

Now feed it an unrecognised severity. The whole run is rejected:

```powershell
python riskreg.py --register .lab/chaos.json ingest data/drill-bad-input --as-of 2026-10-21
```

Expected (exit 2):

```text
error: unknown value 'SEVERE' for 'severity'
```

**Fix-it challenge:** copy `config` to `.lab/myconfig`. Add `BRAND_NEW_DETECTOR` to a suitable scenario and add `gcp:sample-unknown` to `scopes.yaml` with a business unit listed under `owners`, `criticality` and `internet_exposed`. Use a fresh register with `--config .lab/myconfig` placed before `ingest` and before `gate`. **Pass condition:** the gate prints `GATE PASS`.

### Lab 9: What-if with a compensating control

This writes a copy of the configuration with a **sample** control. A real one needs evidence that someone has checked: the tool checks only that the evidence field is filled in and the date is still valid.

```powershell
python scripts/whatif.py gcp:sample-platform 2026-12-31
```

Expected (exit 0):

```text
wrote .lab/config with a sample control on gcp:sample-platform until 2026-12-31
```

```powershell
python riskreg.py --register .lab/whatif.json reset
```

Expected (exit 0):

```text
register reset
```

```powershell
python riskreg.py --register .lab/whatif.json --config .lab/config ingest data/day01 --as-of 2026-10-01
```

Expected (exit 0):

```text
ingested 5 finding rows as of 2026-10-01: 3 risks, 4 new history events
```

```powershell
python riskreg.py --register .lab/whatif.json explain RSK-437BDB3B
```

Expected (exit 0):

```text
RSK-437BDB3B  Remote administration open to the internet  [platform]
status      OPEN (owner: platform-director)
likelihood  min(5, severity HIGH=3 + exposed 1 + breadth 0) = 4
assessed    4 x impact 4 = 16
residual    max(1, 4 - controls 1) x 4 = 12 High
evidence    open resources=1 suppressed=0 unknown=0 stale=0
exception   not started
  gcp   open       last_seen=2026-10-01 //compute.googleapis.com/projects/sample-platform/global/firewalls/vendor-ssh
```

**Your turn:** rerun the helper with `2026-09-30`, reset, and ingest again. What happens to the credit?

### Lab 10: Attack the audit history

First, verify the real register and note its head hash:

```powershell
python riskreg.py verify
```

Expected (exit 0):

```text
OK: 14 events, head 47229c72d0290b8ae368c90ed64b001cae2b8aa37d219e4067090040ba8d3d74
```

An amateur marks the worst risk CLOSED:

```powershell
python scripts/tamper.py
```

Expected (exit 0):

```text
wrote .lab/tampered.json with RSK-35EC06AF falsely CLOSED
```

```powershell
python riskreg.py --register .lab/tampered.json verify
```

Expected (exit 1):

```text
FAIL: register contents differ from the last commit
```

A smarter attacker recomputes every hash. **This passes**, which is the point:

```powershell
python scripts/tamper.py --rechain
```

Expected (exit 0):

```text
wrote .lab/tampered.json with RSK-35EC06AF falsely CLOSED
```

```powershell
python riskreg.py --register .lab/tampered.json verify
```

Expected (exit 0):

```text
OK: 14 events, head d83a2719405a7d294a512bb60edead22507187b38ff8aa9b9cfdb9e578e01bce
```

Compare it with the head you saved earlier:

```powershell
python riskreg.py --register .lab/tampered.json verify --expect-head 47229c72d0290b8ae368c90ed64b001cae2b8aa37d219e4067090040ba8d3d74
```

Expected (exit 1):

```text
FAIL: head hash differs from the externally saved value
```

### Lab 11: Produce the board pack

```powershell
python riskreg.py report --out .lab/report
```

Expected (exit 0):

```text
wrote register.csv and heatmap.svg
```

Open `.lab/report/register.csv` in a spreadsheet and `.lab/report/heatmap.svg` in a browser. Response cost says `NOT ESTIMATED` because the tool has no basis for a figure.

### Final check

```powershell
python scripts/verify_readme.py
```

This reruns every command above that shows expected output. Review README changes from untrusted contributors first, because it executes them.

## Use your own exports

> **Keep real exports and registers out of a public repository.** They are a map of your weaknesses. Work in a private location; `.lab/` is ignored by Git, but other folders are not.

1. Create a folder containing any of `aws.json`, `azure.json` or `gcp.json`, matching the shapes below. Merge all pages first.
2. Replace the sample control IDs in `config/catalog.yaml` with the IDs in your exports.
3. Replace `config/scopes.yaml`, and agree `config/policy.yaml` with your risk committee. Empty the sample exceptions: `exceptions: []`.
4. Ingest into a new register with `--as-of` set to the collection date.

| File | Top level | Fields read |
|---|---|---|
| `aws.json` | `Findings[]` | `Id`, `GeneratorId`, `AwsAccountId`, `Title`, `Severity.Label`, `Resources[].Id`, `UpdatedAt`; optional `Compliance.Status`, `Workflow.Status`, `RecordState` |
| `azure.json` | `value[]` | `id`, `name`, `properties.displayName`, `.status.code`, `.metadata.severity`, `.resourceDetails.id` (Azure subscription resources only) |
| `gcp.json` | `listFindingsResults[]` | `finding.name`, `.category`, `.resourceName`, `.severity`, `.state`, `.eventTime`, optional `.mute`; `resource.projectDisplayName` |

- **Azure:** your export must include `properties.metadata.severity`. The response shape documented here has no timestamp, so freshness depends on a truthful `--as-of`. Re-ingesting an old Azure file under a new date would make it look current.
- **Google Cloud:** the adapter keys scopes on the project display name, which may not be unique. For production, change it to an immutable project identifier.
- **Format confidence:** AWS workflow and compliance values and the Azure shape were checked against provider documentation. The AWS record states and severity labels were not fully listed on the pages retrieved. For Google, a documentation example informed field names and `ACTIVE` / `MUTED` naming, but the reference pages were truncated: confirm `INACTIVE`, the severity list and the outer row shape against a real export.

## Reference

| Command | Purpose |
|---|---|
| `ingest FOLDER --as-of DATE [--exceptions FILE]` | Update the register |
| `list` | Ranked risks |
| `explain RISK_ID` | Score arithmetic and evidence |
| `history` | Risk events |
| `gate [--today DATE]` | Fail on unmapped, unowned, stale or overdue-above-appetite items |
| `verify [--expect-head HASH]` | Integrity check |
| `report [--out DIR]` | CSV and heatmap |
| `reset` | Delete a lab register, including its history |

`--register` and `--config` go **before** the command. Exit codes: `0` success, `1` gate or integrity failure, `2` bad input or usage.

**Gate semantics:** a new Critical risk does not fail the gate on day one. It fails once overdue, if above appetite and not accepted. If your policy blocks new Criticals immediately, change `gate`.

**NIST alignment:** the first 12 CSV columns follow the fields of the notional cybersecurity risk register in NIST IR 8286 Rev. 1; four more are added here. This is a column mapping, **not** a compliance or conformance claim. The scoring, appetite and SLA values are this project's examples, not NIST's.

## Limits

- It reads files. It does not call cloud APIs, open tickets or fix resources.
- Next-page tokens are rejected, but the tool cannot otherwise prove an export is complete.
- A resolved finding is only as reliable as the scanner and the export. Absent findings are never auto-closed, so deleted resources need explicit scanner evidence or a reviewed process.
- Single writer only. There is no file lock or database transaction.
- `approved_by` is text. Enforce identity with your source control or identity system.
- Changing mappings so that findings leave an existing risk is refused. There is no migration command yet.
- Dates for deadlines are whole calendar days. Provider timestamps keep their time for ordering.
- The history grows without limit, and the whole register is held in memory. It has not been load-tested.
- Fortune 500 operation needs the dashed parts of diagram 15, plus security and risk-owner review.

## Sources

- [AWS: required ASFF attributes](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format-type-taxonomy.html)
- [AWS: workflow status](https://docs.aws.amazon.com/securityhub/latest/userguide/finding-workflow-status.html)
- [AWS: compliance status](https://docs.aws.amazon.com/securityhub/latest/userguide/controls-overall-status.html)
- [Azure: assessments list API](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/assessments/list)
- [Google Cloud: creating and managing findings](https://docs.cloud.google.com/security-command-center/docs/how-to-api-create-manage-findings)
- [NIST IR 8286 Rev. 1](https://csrc.nist.gov/pubs/ir/8286/r1/final)
