# Agent Skills

Free skills for building things with AI agents.

## Skills

- [spec-review](skills/spec-review/SKILL.md): a sub-agent that never saw your discussion reads the draft spec and reports what is unclear, contradictory or undecided, before anyone builds from it. Also on [Agensi](https://agensi.io/skills/spec-review-fresh-reader-check-before-you-build).
- [skill-gardener](skills/skill-gardener/SKILL.md): audits the skills you have installed and gives each one verdict (Keep, Optimize, Investigate or Remove) with evidence. Read-only. Also on [Agensi](https://agensi.io/skills/skill-gardener-audit-and-prune-your-agent-skills).
- [privacy-check](skills/privacy-check/SKILL.md): stops personal data from reaching public repositories, skills and reports. Includes a [reusable CI workflow](skills/privacy-check/CI.md).

## Install

Copy the skill folder you want into your agent's skills folder. For Claude Code:

```sh
git clone https://github.com/ron03wlb/agent-skills.git
mkdir -p ~/.claude/skills
cp -R agent-skills/skills/spec-review ~/.claude/skills/
```

Then start a new session and ask for it, for example "review this spec" or "audit my skills".

More of my skills are on [Agensi](https://agensi.io/creators/ef-fm03).

## License

Apache License 2.0 for skills that include a `LICENSE` file in their folder.
