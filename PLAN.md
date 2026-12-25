# Detection Rules with Automated Testing

Status: milestones 1–6 implemented and tested offline on synthetic data (2026-12-25); see README.md and REPORT.md. The queries have not been checked against live Splunk fields yet.
Difficulty: Intermediate
Owner: Omar

## Goal

Maintain five Sigma detections with positive/benign fixtures, target-SIEM validation and GitHub Actions checks.

## Requirements

- Five concrete behaviors and known telemetry from Projects 02/03/04.
- Python environment, Sigma tooling and a selected supported Splunk conversion backend, verified at build time.
- Labeled sanitized fixtures and expected outcomes.
- GitHub repository only when Omar asks to publish; local-first development.

## Shared lab and setup decisions

- Host is Windows; reuse Omar's existing Ubuntu target, Kali VM, VS Code, Git and Python where applicable.
- Inventory available RAM, CPU, free storage, VM network settings and existing tool versions before provisioning anything. Run only the VMs needed for the current milestone. A Windows evaluation VM is needed only for the Windows exercises.
- Record chosen software versions and current official installation steps during implementation. Resource sizing and license limits must be checked against the actual host and chosen software; this plan does not assume unlimited capacity or licenses.
- Use a separate virtual environment for Python dependencies. Keep credentials, private captures, real mail, VM disks and environments out of Git.
- Keep attack-shaped activity inside the owned, isolated lab. Use synthetic accounts and data for shareable evidence.

## Dependencies

Prefer Projects 02 and 03; Project 04 supplies optional network cases.

## Build milestones

1. Select five bounded behaviors and document event fields, telemetry configuration and ATT&CK mappings.
2. Write Sigma rules with clear titles, selection logic, severity and false-positive notes.
3. Add validation for syntax and metadata, then conversion to the chosen SIEM query language.
4. Test actual match behavior with a supported evaluator or an integration lane against the lab SIEM; conversion alone is not a detection test.
5. Add positive and benign cases and record expected matches.
6. Configure CI for available automated lanes; mark any manual integration lane honestly and protect its secrets.

## Validation and acceptance tests

- A broken rule causes the validation job to fail.
- Each rule matches its positive case and is assessed against a meaningful benign case.
- A deliberate matching-logic regression is caught by the behavior tests.
- Converted queries are checked against real lab fields before any coverage claim.

## Portfolio deliverables

- Five Sigma rules and generated/verified queries
- Fixtures, test harness and CI workflow
- Rule coverage table linking prerequisites, tests and limitations
- Concise README: purpose, requirements, setup, sample usage, results, limits and next steps.
- REPORT.md: investigation/design decisions, test methods, results and evidence references.
- Evidence index with collection time, environment versions, reproduction commands and sanitized sample identifiers.

## Suggested repository layout

```text
README.md
PLAN.md
REPORT.md
configs/       Sanitized configuration templates
src/           Scripts or detection logic, when applicable
tests/         Meaningful automated tests, when applicable
examples/      Synthetic events or samples
evidence/      Sanitized outputs, screenshots and evidence index
```

Only PLAN.md exists initially. Add other files when their content is actually produced. A documented manual validation is acceptable where a meaningful automated test is not available; label it clearly.

## Definition of done

Five rules have syntax checks and proven match behavior; CI receipts distinguish unit checks from SIEM integration.

## Limits to explain

ATT&CK mapping is not proof of technique coverage; passing syntax or conversion does not establish detection accuracy.

## First working session

1. Read this plan and inventory the prerequisites that already exist.
2. Resolve environment details before choosing installation commands.
3. Complete the first milestone and capture its evidence before expanding scope.

This is a planning project. Do not install software, modify the existing lab, publish a repository, or start simulations until Omar asks to begin implementation.
