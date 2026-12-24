---
name: privacy-check
description: Blocks publishing when content leaks the owner's personal data (name, company, email, host name, local paths, keys). Use before publishing or packaging a skill, before pushing to or opening a PR in a public repository, before publishing or sending a report or web page outside, and when adding this check to a repository's CI.
---

# Privacy check

A **gate** in front of everything public. The content goes out only after the gate prints `RESULT: PASS`.

`CHECK` below stands for `python3 -I <this skill's folder>/scripts/privacy_check.py`. It needs Python 3.9 or later and nothing else.

## Run the gate

1. Pick every row that applies, and check the exact bytes that will be published: the built page rather than its source, the finished zip rather than its folder.

   | About to | Run |
   |---|---|
   | Publish or package a skill | `CHECK path/to/skill` and `CHECK skill.zip` |
   | Push to a public repository | `CHECK . --git origin/main..HEAD --branch "$(git branch --show-current)"` from its root, after `git fetch` |
   | Publish a repository for the first time | `CHECK . --git HEAD --branch <name>`, which covers the whole history |
   | Publish a report or web page | `CHECK report.html` |
   | Post a PR title, PR body, release note or message | pipe the text to `CHECK -` |

2. Act on the exit code:

   | Exit | Meaning | Action |
   |---|---|---|
   | 0 | Everything was checked, nothing matched | Publish |
   | 1 | `HIT <place>:<line> <rule>` | Stop. Fix the content, then run again |
   | 2 | Something could not be checked: missing word list, `UNCHECKED` file, bad range | Stop. Make it checkable, then run again |

3. The gate is done when the last run covers the final bytes and exits 0. Any edit after that needs a new run.

When reporting a hit, give the place and the rule only. The matched text stays out of chat, commits, PRs and logs.

### Fixing a hit

- **`WORD`, `EMAIL`, `HOME-PATH`, `LOCAL-HOST`** in a file: replace with an invented value (`Jane Doe`, `<name>`).
- **`KEY-*`**: treat the key as leaked. Tell the owner to revoke it, then remove it.
- **`GIT-IDENTITY`** or a hit in a commit message: set the repository's `user.email` to the GitHub noreply address and rewrite the unpublished commits.
- **`blob:<id> <path>`**: an earlier commit in the range holds the text even if the latest one does not. `git log --all --find-object=<id>` finds it; rewrite that commit.
- **`UNCHECKED`**: open the file and look at it, including its metadata, or convert it to text. Then add an allowlist entry.
- **Already pushed**: tell the owner. A rewrite does not recall what was public.

## Word list

One term per line, UTF-8, `#` for comments. It holds the owner's real data, so the owner writes it, and it stays outside every repository. The check refuses a list inside one.

Sources, first match wins: `--words FILE`, `$PRIVACY_CHECK_WORDS` (the words themselves), `$PRIVACY_CHECK_WORDS_FILE` (a path), `~/.config/privacy-check/words.txt`. A missing or empty list exits 2; ask the owner to create it.

- Case, full-width forms, URL, HTML and `\u` escapes are folded.
- A space matches any punctuation, line break or nothing: `jane doe` also finds `JaneDoe` and `jane_doe`.
- A term matches inside longer words. For short terms write `whole:acme`, which needs a non-alphanumeric neighbour on both sides.
- List every spelling separately: native script, romanisations, both name orders, nicknames, traditional and simplified forms.

`--general-only` skips the list and says so. It is for fork pull requests; it does not open the gate for the owner's own publishing.

## Allowlist

`.privacy-check-allow` in the current folder, or `--allow FILE`. One exception per line, with a reason:

```text
# RULE | path glob | value glob | reason
EMAIL | docs/*.md | *@example.com | invented addresses in the examples
UNCHECKED | assets/logo.png | * | viewed by hand, metadata removed
```

The file is public: describe the exception without writing the private value. Paths inside a zip look like `skill.zip!folder/file`; a commit is `commit:<first 12 characters>`. `WORD` and `UNCHECKED` take `*` as the value. An entry with `*` for both path and value is rejected.

## Add the check to CI

Read [`CI.md`](CI.md) when connecting a repository or when the CI check fails.
