---
codename: supermgmt
title: CI concurrency groups name their workflow
type: task
status: active
priority: P2
size: XS
issue: 188
prs: [189]
related_issues: [181, 188]
depends_on: []
supersedes: []
related_specs: []
created: 2026-12-18
updated: 2026-12-18
---

# CI concurrency groups name their workflow

## Contexto / problema

`/pm policy validate` requires every concurrency group to contain `github.workflow` and a ref. `ci.yml`, `codeql.yml` and `dependency-review.yml` used a literal prefix (`ci-`, `codeql-`, `dependency-review-`) instead, so `apply-pr` refused every pull request of the repository. Timeouts and the cancellation of pushes to main were already fixed in #181.

## Scope

**Entra:**
- The three groups start with `${{ github.workflow }}-` instead of the literal prefix.

**No entra:**
- Any change to `cancel-in-progress`, triggers, permissions or timeouts.

## Criterios de aceptación

### Scenario: the policy validate passes
- **Given** the three workflows with the new groups
- **When** `/pm policy validate` runs
- **Then** it reports no discrepancies

### Scenario: cancellation is unchanged
- **Given** each workflow's `name:` equals its old literal prefix
- **When** a pull request is pushed twice, or main receives two pushes
- **Then** the earlier pull-request run is cancelled and no run on main is cancelled, as before

## Notas técnicas / riesgos

- Renaming a workflow later renames its group; a run in progress under the old name is then not cancelled.

## Referencias

- #181 (timeouts and main never cancelled).
