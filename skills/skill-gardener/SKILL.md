---
name: skill-gardener
description: Audit a catalog of agent skills (SKILL.md folders) for stale, redundant, unsafe, or low-value skills and classify each as keep, optimize, investigate, or remove, with evidence and the smallest next action. Use for recurring skill maintenance or when asked which skills need improvement or retirement. Read-only; never edits or deletes skills.
---

# Skill Gardener

Garden the catalog: preserve distinct value, trim instruction sediment, and recommend removal only from evidence.

Reply to the user in the language they are using; keep verdict names (`Keep`, `Optimize`, `Investigate`, `Remove`) as written so reports stay comparable.

## 1. Establish the catalog

Ask for, or infer from the request, the roots to audit: a repository, a skills folder such as `.claude/skills` or `.agents/skills`, or both. Read the repository's agent instructions (`AGENTS.md`, `CLAUDE.md`, or similar) when present, then discover every `SKILL.md` under the roots. For each skill, record its invocation metadata (frontmatter `name`, `description`, and any flag that limits when it may run) and every surface that publishes, documents, routes to, or depends on it: READMEs, manifests, install lists, other skills that name it. Preserve any lifecycle buckets the catalog already uses, such as promoted, personal, draft, miscellaneous, or deprecated.

This step is complete when every discovered skill has an identity, invocation mode, lifecycle bucket, and set of companion surfaces.

## 2. Gather health evidence

Inspect each skill, then compare the catalog as a whole:

- **Reachability:** name, path, description, invocation policy, routers, manifests, READMEs, and docs agree with each other.
- **Pointers:** every file, script, command, or other skill the body names exists and is loadable from where the skill runs.
- **Invocation:** the description says what the skill does and when to use it, so an agent can pick it without reading the body; skills that must run only on request say so.
- **Hierarchy:** the body reads top-down as ordered steps; detail needed only on one branch lives in a referenced file rather than in the main path.
- **Completion:** each step ends in a checkable condition ("done when…"), not an open-ended activity.
- **Relevance:** instructions still match the available tools, paths, commands, domain terms, and repository policy.
- **Distinct value:** the skill owns a useful job or reusable discipline that neighbouring skills do not already cover.
- **Load:** the description earns its permanent context cost; the body carries no duplicated meaning, stale caches, instructions that change nothing (no-ops), or unrelated branches.
- **Safety:** no secrets, personal data, or instructions that would take destructive or outward-facing actions without confirmation.
- **Lifecycle:** deprecation, supersession, migration notes, issue history, and Git history support the claimed status.

Treat metrics and absence as navigation only. Age, low edit frequency, low reference count, length, or apparent non-use never proves that a skill should be removed.

## 3. Assign one verdict per skill

Use exactly one verdict:

| Verdict | Evidence bar |
| --- | --- |
| `Keep` | The skill has a distinct reachable job and no material defect supported by current evidence. |
| `Optimize` | The job remains useful, and a concrete pointer, structure, execution, relevance, duplication, safety, or packaging defect is evidenced. |
| `Investigate` | A plausible problem exists, but the evidence needed for a safe change or retirement is missing. |
| `Remove` | One exact deletion is supported by a **removal invariant** and repository evidence that the invariant holds. |

A removal invariant states why deleting this exact skill preserves every supported job. It must identify the successor or prove the job is intentionally retired, account for every router, dependency, package, docs, and compatibility surface, and name any migration or deprecation required for users. A promoted or public skill without that evidence is `Investigate`, never `Remove`.

For every non-`Keep` verdict, cite exact paths and lines, explain the user or agent impact, and propose the smallest next action. Prefer optimizing a live skill over splitting or replacing it unless the catalog evidence shows a genuinely independent trigger or owner.

This step is complete when every discovered skill appears exactly once in the verdict matrix and every `Remove` row carries a complete removal invariant.

## 4. Report, do not mutate

Return:

1. **Coverage**: roots, skill count, companion surfaces checked, and evidence gaps.
2. **Action queue**: `Remove` first, then `Optimize`, then `Investigate`, ordered by impact and confidence.
3. **Verdict matrix**: every skill with verdict, confidence, evidence, and smallest next action.
4. **Removal plans**: one section per `Remove` verdict listing the invariant, affected surfaces, migration or deprecation needs, and verification needed before deletion.
5. **Clean result**: when no action is justified, say `Skill garden is clean` and still include coverage plus the verdict matrix.

Remain read-only. Do not edit, deprecate, move, or delete skills; do not change manifests or open tracker items. Changes the user approves are separate work after this report.
