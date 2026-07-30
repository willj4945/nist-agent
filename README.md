# NIST RMF Compliance Agent

An AI-assisted security control assessment tool designed to accelerate the RMF authorization process by aggregating evidence from cloud-native security services, assessing controls at the objective level per NIST SP 800-53A, and producing machine-readable OSCAL Assessment Results for use by Security Control Assessors (SCAs) and Authorizing Official (AO) staff.

> **Important:** This tool assists human assessors. It does not make risk acceptance decisions. The Authorizing Official retains sole authority to accept or reject residual risk under FISMA and NIST SP 800-37.

---

## Table of Contents

1. [Purpose and Scope](#purpose-and-scope)
2. [Where This Fits in the RMF](#where-this-fits-in-the-rmf)
3. [What the Agent Does and Does Not Do](#what-the-agent-does-and-does-not-do)
4. [Architecture Overview](#architecture-overview)
5. [AWS Data Sources](#aws-data-sources)
6. [Assessment Engine](#assessment-engine)
7. [OSCAL Output](#oscal-output)
8. [Downstream Use — Data Pipelines and Risk Dashboards](#downstream-use)
9. [Tech Stack](#tech-stack)
10. [Deployment — Current Phase](#deployment)
11. [Roadmap](#roadmap)
12. [References](#references)

---

## Purpose and Scope

The traditional RMF assessment process requires an SCA to manually gather evidence across dozens of tools and data sources, map that evidence to control objectives defined in NIST SP 800-53A, document findings, and produce an assessment report — a process that can take weeks or months for a moderately complex system.

This project automates the evidence-gathering and initial finding-generation steps. The agent:

- Connects to cloud-native security services (AWS Security Hub, Inspector, GuardDuty, CloudTrail, CloudWatch)
- Normalizes findings across those sources into a common evidence schema
- Reasons at the **objective level** (per 800-53A) rather than just the control level — assessing whether evidence is sufficient, identifying gaps, and characterizing residual risk
- Produces output in **OSCAL Assessment Results format**, enabling both human review and machine ingestion into downstream data pipelines

The result is a pre-populated assessment package that an SCA can review, adjust, and validate — compressing the evidence-gathering and preliminary-findings phase from weeks to hours.

---

## Where This Fits in the RMF

The RMF (NIST SP 800-37 Rev 2) defines six steps: Categorize → Select → Implement → Assess → Authorize → Monitor.

This tool operates in **Step 4 (Assess)** and feeds directly into **Step 5 (Authorize)**.

```
RMF Step 4 — ASSESS                         RMF Step 5 — AUTHORIZE
─────────────────────────────────────────    ──────────────────────
  Traditional:                                AO reviews SAR,
    SCA manually gathers evidence             accepts or rejects
    SCA documents findings per 800-53A        residual risk
    SCA produces SAR                          Issues ATO or DATO

  With this agent:
    Agent gathers evidence from AWS ──►  SCA validates findings ──► AO decision
    Agent reasons at objective level         (human in the loop)       (human only)
    Agent produces OSCAL AR draft
```

The SCA remains responsible for validating the agent's findings, applying professional judgment, and signing the Security Assessment Report (SAR). The AO's role is unchanged.

---

## What the Agent Does and Does Not Do

### The Agent Does

- Retrieve security findings from AWS services (Security Hub, Inspector, GuardDuty, CloudTrail, CloudWatch)
- Map findings to NIST 800-53 Rev 5 controls and 800-53A assessment objectives
- Assess each objective as **Satisfied**, **Other Than Satisfied**, or **Not Applicable**
- Assign a **confidence level** (High / Medium / Low) based on evidence completeness
- Identify **evidence gaps** — where coverage is insufficient to make a determination
- Produce a **risk narrative** summarizing systemic weaknesses and high-impact findings
- Output results in **OSCAL Assessment Results (AR)** format

### The Agent Does Not Do

- Accept or reject risk — that is the AO's sole authority
- Replace SCA professional judgment — the SCA reviews, adjusts, and validates all findings
- Make authorization recommendations — it characterizes findings, not decisions
- Substitute for penetration testing or manual assessment methods where required

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                       CONNECTOR LAYER                           │
│                                                                 │
│   AWS Security Hub ──►  Primary aggregator; NIST 800-53 Rev 5  │
│   AWS Inspector    ──►  Vulnerability findings (EC2, ECR, λ)   │
│   AWS GuardDuty    ──►  Threat detection; IR-related controls  │
│   AWS CloudTrail   ──►  Audit logs; accountability controls    │
│   AWS CloudWatch   ──►  Metrics and operational evidence       │
└────────────────────────────┬────────────────────────────────────┘
                             │  Raw findings (tool-native format)
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                   EVIDENCE NORMALIZATION                        │
│                                                                 │
│   Translates tool-specific findings into a common evidence      │
│   schema. Evidence comes in two shapes:                         │
│     - EvidenceRecord: pass/fail scanner findings (Security Hub, │
│       Inspector, GuardDuty, Prowler) → testing statements        │
│     - ImplementationEvidence: config/code/IaC evidence showing  │
│       how a control is built → implementation statements        │
│   Each record is tagged with:                                   │
│     - 800-53 control ID (e.g., SI-2)                           │
│     - 800-53A objective ID (e.g., SI-2(1)(a))                  │
│     - Source, timestamp, and a raw/location reference           │
└────────────────────────────┬────────────────────────────────────┘
                             │  Normalized evidence records
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                    ASSESSMENT ENGINE                            │
│                                                                 │
│   Operates in a ReAct loop (Reason → Act → Reason → Act...)    │
│   for each control objective in scope:                          │
│                                                                 │
│   1. Reason: What does this objective require?                  │
│   2. Act:    Retrieve relevant evidence records                 │
│   3. Reason: Is the evidence sufficient?                        │
│              Are there gaps or contradictions?                  │
│   4. Act:    Request additional evidence or produce finding     │
│                                                                 │
│   Output per objective:                                         │
│     Finding:     Satisfied / OtherThanSatisfied / N/A          │
│     Confidence:  High / Medium / Low                            │
│     Gap:         Missing or insufficient evidence               │
│     Rationale:   The full reasoning chain (auditable)           │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                    RISK AGGREGATION                             │
│                                                                 │
│   Rolls up objective-level findings to:                         │
│     - Control-level status                                      │
│     - Control family summary                                    │
│     - System-level risk posture                                 │
│   Identifies patterns: systemic weaknesses, high-impact         │
│   unsatisfied controls, compensating control relationships      │
│   Produces risk narrative for AO package                        │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                 OSCAL ASSESSMENT RESULTS (AR)                   │
│                                                                 │
│   Machine-readable output (JSON) per NIST OSCAL schema:         │
│     observations[]  — evidence records with source citations    │
│     findings[]      — per-objective findings with rationale     │
│     risks[]         — risk characterizations                    │
│   Human-readable annex: risk narrative and open findings        │
│                                                                 │
│   ──► SCA review and validation                                 │
│   ──► AO decision package                                       │
│   ──► Downstream data pipelines (Databricks, etc.)             │
└─────────────────────────────────────────────────────────────────┘
```

---

## AWS Data Sources

| Service | Controls Supported | Primary Use |
|---|---|---|
| **Security Hub** (NIST 800-53 standard) | All families | Coarse control mapping; aggregated posture baseline |
| **AWS Inspector** | SI-2, RA-5, SA-11 | Vulnerability findings for EC2, ECR container images, Lambda functions |
| **AWS GuardDuty** | IR-4, IR-5, SI-4, AU-6 | Threat detection events; anomalous behavior indicators |
| **AWS CloudTrail** | AU-2, AU-3, AU-9, AC-2 | Audit event logs; accountability and access control evidence |
| **AWS CloudWatch** | AU-12, SI-4, CP-10 | Operational metrics; alerting and monitoring evidence |

**Note on Security Hub:** Security Hub's built-in NIST 800-53 Rev 5 standard provides control-level pass/fail scores. The assessment engine uses this as a starting point and goes deeper — reasoning at the objective level where Security Hub only operates at the control level, and identifying cases where a passing score masks insufficient evidence.

---

## Assessment Engine

The engine is built on the **ReAct pattern** (Reasoning + Acting), implemented using Claude (Anthropic) with structured tool use. Each tool corresponds to a specific evidence source:

```
Tool                          Maps to
─────────────────────────     ──────────────────────────────
get_security_hub_findings()   Security Hub NIST standard findings
get_inspector_findings()      Vulnerability scan results
get_guardduty_findings()      Threat detection events
get_cloudtrail_events()       Audit log queries
get_cloudwatch_metrics()      Operational telemetry
```

For each control objective, the agent:

1. Reads the objective text from its 800-53A knowledge base
2. Determines which tool(s) to call to gather relevant evidence
3. Evaluates whether the retrieved evidence satisfies the objective
4. Iterates if evidence is incomplete (calling additional tools or narrowing the query)
5. Produces a structured finding with full reasoning chain

The reasoning chain is preserved in the OSCAL output as the basis for SCA review and audit trail.

---

## OSCAL Output

Each control gets two outputs, one per evidence shape:

- **Implementation statement** — built from `ImplementationEvidence`, describing how the control is implemented. Maps to an OSCAL **System Security Plan (SSP)** `control-implementation` entry.
- **Testing statement** — built from `EvidenceRecord` findings, describing how the control was tested and the result. Maps to an OSCAL **Assessment Results (AR)** `finding`, as shown below.

Output conforms to the [NIST OSCAL Assessment Results](https://pages.nist.gov/OSCAL/) schema (JSON). A typical assessment produces:

```json
{
  "assessment-results": {
    "metadata": { ... },
    "import-ap": { ... },
    "results": [{
      "reviewed-controls": { ... },
      "observations": [
        {
          "uuid": "...",
          "description": "Inspector finding: 12 critical CVEs on ec2-prod-*",
          "methods": ["EXAMINE", "TEST"],
          "relevant-evidence": [{ "href": "...", "description": "Inspector scan 2026-06-29" }],
          "props": [{ "name": "control-id", "value": "SI-2" }]
        }
      ],
      "findings": [
        {
          "uuid": "...",
          "title": "SI-2(1)(a) — Flaw identification and reporting",
          "target": { "status": { "state": "not-satisfied" } },
          "related-observations": ["...uuid..."],
          "remarks": "Inspector identifies 12 critical CVEs exceeding 30-day remediation threshold. Patch cadence evidence from CloudTrail shows last patching cycle 47 days ago. Finding: Other Than Satisfied. Confidence: High."
        }
      ],
      "risks": [ ... ]
    }]
  }
}
```

OSCAL output is validated against the NIST schema before delivery. Invalid documents are flagged and not delivered to the pipeline.

---

## Downstream Use

The OSCAL JSON output is structured for direct ingestion into data pipelines. The three primary arrays — `observations`, `findings`, and `risks` — flatten naturally into tabular form:

| Delta Lake Table | Key Columns | Use |
|---|---|---|
| `findings` | control_id, objective_id, status, confidence, assessment_date | Control status trending, POA&M tracking |
| `observations` | observation_id, finding_id, source_service, evidence_value | Evidence audit trail, SCA review |
| `risks` | risk_id, characterization, finding_refs, response | Risk roll-up, AO dashboard |

This enables:
- **Trend analysis** — is the security posture improving between assessments?
- **Control family risk views** — where are the systemic weaknesses?
- **AO dashboards** — aggregated risk picture across multiple systems
- **POA&M generation** — open findings with risk characterization pre-populated
- **Continuous monitoring** — running assessments on a schedule rather than point-in-time

---

## Tech Stack

| Component | Technology | Notes |
|---|---|---|
| Language | Python 3.11+ | Where OSCAL tooling lives |
| LLM / Agent | Anthropic Claude API (claude-sonnet-4-6) | Tool use for ReAct loop |
| AWS connectors | `boto3` | Native AWS SDK |
| OSCAL library | `compliance-trestle` (IBM) | Schema validation, AR generation |
| Runtime | AWS ECS (Fargate) or Lambda | ECS for multi-control assessments; Lambda for event-driven |
| Output storage | AWS S3 | OSCAL AR JSON; versioned by assessment run |
| Authentication | IAM roles (least privilege) | No hardcoded credentials |

---

## Deployment — Current Phase

**Phase 1 (current):** Single AWS account, unclassified, cloud-native sources only.

Prerequisites:
- AWS account with Security Hub enabled (NIST SP 800-53 Rev 5 standard activated)
- Inspector, GuardDuty, and CloudTrail enabled
- Anthropic API key (stored in AWS Secrets Manager)
- IAM role with read-only access to Security Hub, Inspector, GuardDuty, CloudTrail, CloudWatch

Setup and configuration instructions will be added as the implementation matures.

---

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | Cloud (AWS), unclassified, Security Hub + Inspector + GuardDuty + CloudTrail | In development |
| 2 | Additional AWS sources; multi-account aggregation | Planned |
| 3 | On-premises connectors: ACAS, Tanium, MDE, STIG .ckl | Planned |
| 4 | Air-gapped / classified deployments (local LLM inference) | Future |
| 5 | Continuous monitoring mode; automated POA&M generation | Future |

---

## References

### Authoritative NIST Sources (free at csrc.nist.gov)

- **NIST SP 800-53 Rev 5** — Security and Privacy Controls for Information Systems and Organizations (the control catalog)
- **NIST SP 800-53A Rev 5** — Assessing Security and Privacy Controls (the assessment procedures — the objective-level decomposition this tool operates against)
- **NIST SP 800-37 Rev 2** — Risk Management Framework for Information Systems and Organizations (the RMF process)
- **NIST OSCAL** — Open Security Controls Assessment Language (oscal.io / pages.nist.gov/OSCAL)

### Agent Architecture

- Anthropic, "Building Effective Agents" (anthropic.com/research)
- Yao et al., "ReAct: Synergizing Reasoning and Acting in Language Models" (2022) — the conceptual basis for the assessment engine's reasoning loop
