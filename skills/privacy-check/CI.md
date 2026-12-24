# CI setup

CI is the second gate: it runs after a push, when the content is already public. The local run in [`SKILL.md`](SKILL.md) is what prevents the leak.

## 1. Add the caller workflow

`.github/workflows/privacy.yml` in the calling repository:

```yaml
name: Privacy

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  privacy:
    uses: ron03wlb/agent-skills/.github/workflows/privacy-check.yml@<full commit SHA>
    secrets:
      PRIVACY_CHECK_WORDS: ${{ secrets.PRIVACY_CHECK_WORDS }}
```

Pin the full SHA of a commit on this repository's `main`. The checker is taken from the same commit. Keep the trigger `pull_request`; the workflow fails on `pull_request_target`.

It checks all files, the commits and file versions the event adds, and the branch name. Events other than push, pull request and merge queue check the whole history.

## 2. Set the secret (repository owner)

```sh
gh secret set PRIVACY_CHECK_WORDS --repo <owner>/<repo> < ~/.config/privacy-check/words.txt
```

Repeat it whenever the list changes. Dependabot pull requests read a separate store: add `--app dependabot` to a second run if the repository uses Dependabot.

| Situation | Result |
|---|---|
| Secret set | Word list and general rules run |
| Pull request from a fork | General rules run; a warning and the summary say `WORD LIST NOT CHECKED` |
| Secret missing anywhere else | The check fails |

A green check on a fork pull request does not cover the word list. Check it out and run the local gate before merging.

## 3. Make it required (repository owner)

After the workflow has run once:

1. Open Settings → Rules → Rulesets → New branch ruleset.
2. Set enforcement to Active and target the default branch.
3. Turn on "Require a pull request before merging" and "Require status checks to pass".
4. Add the check `privacy / check` with GitHub Actions as its source.
5. Keep the bypass list empty.

The first name is the job in the caller workflow, so renaming that job changes the check name.

Review every pull request that touches `.privacy-check-allow` or `.github/workflows/`: both can weaken the check.

## Known gaps

The check misses:

- text inside images, PDFs, audio and other binary files (listed as `UNCHECKED`), and tar or gzip archives
- terms absent from the word list, and personal data no rule covers, such as phone numbers, street addresses and ID numbers
- text disguised on purpose: `jane at example dot com`, look-alike letters, base64 outside a `data:` URI, strings joined by code
- passwords and tokens without a known prefix
- PR titles and bodies, issue text, release notes, annotated tag messages, commit signatures, submodule contents
- a file name that existed only in an intermediate commit of a rename
- anything already public before the check was added

It can also flag harmless text, such as a code expression that ends in `.local` or a package version that looks like an email address. Use an allowlist entry for those.
