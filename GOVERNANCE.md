# Governance

This fork of BearSSL has two maintainers with write access; nearly all of the code is written by one of them (the owner). This file says how it is run, so that a contributor knows what to expect and a user knows what the controls are. One active author, and one admin, are known weaknesses, written down below.

## Members and roles

| Member | Role | Access to sensitive resources |
|---|---|---|
| `zystem` (the owner of the repository) | maintainer: decides, reviews and merges, makes releases, answers security reports, holds the settings of the repository (rulesets, security settings, Dependabot) and the badge entry | admin of the repository and its settings; write access to the CI (the CI has no long-lived secrets: [docs/security-policies.md](docs/security-policies.md)) |
| `Juliesergienko` (invited by the owner on 2026-11-20; a collaborator with write access, checked with `gh api repos/zystem/BearSSL/collaborators` on 2026-12-20) | second maintainer: reviews and merges pull requests, can push a release tag and so run the release workflow, can triage issues | write access to the repository; no access to the settings, rulesets or secrets (the owner is the only admin) |
| contributors | anyone who sends a pull request or an issue | none |

This is the complete list of members with access to sensitive resources; it is changed in this file when a permission is granted or removed. While the owner is the only admin, the settings and the private security reports stay with the owner; the second maintainer can merge and release.

## How the project is run

- **Decisions** are made by the maintainer, in the open: in issues and pull requests, with the reasons in the commit message or in `docs/`.
- **Contributions** come as pull requests and follow [CONTRIBUTING.md](CONTRIBUTING.md).
- **Escalated permissions** (write access to the repository, the right to publish releases, access to the settings) are given only to a person who has contributed accepted changes over time, whose identity is known to the owner, who uses two-factor authentication (GitHub requires it of anyone who contributes code), and who has been reviewed by the owner before the permission is granted. Besides the owner, only the second maintainer has write access; nobody else has any of them.
- **Releases** are made by the release workflow from a tag that the maintainer creates ([docs/releasing.md](docs/releasing.md)); the files of a release are signed keylessly, bound to the workflow, and the tag is signed with the SSH key of the maintainer who makes the release ([docs/verifying-releases.md](docs/verifying-releases.md)).
- **Review of changes**: every change to `master` is a pull request that the automatic gates check (build, tests, sanitizers, CodeQL, dependency review, DCO: [docs/security-policies.md](docs/security-policies.md)). An approval by a person other than the author is **not** enforced: with one active author a required approval would stop every merge, so the checks must pass and nothing more is required.
- **Security reports** go as in [SECURITY.md](SECURITY.md).

## If one maintainer cannot go on

The project must be able to create and close issues, accept changes and release a version within a week of the loss of either maintainer. What each task needs, and who can do it:

| Task | What it needs | Who can do it |
|---|---|---|
| create and close issues, label and answer | write access | either |
| review and merge a pull request | write access; the checks pass (the ruleset on `master`) | either |
| make a release | write access to push a tag; the steps in [docs/releasing.md](docs/releasing.md); the workflow `release.yml` (it calls the shared `release-program.yml` of zystem/ci) signs the files with the identity of that shared workflow and uses the short-lived token of the run | either; the tag is signed with the key of whoever makes it; both keys are in [docs/allowed_signers](docs/allowed_signers) (the second maintainer's key was added on 2026-12-28 and has not signed a tag yet) |
| update the dependencies | Dependabot opens the pull requests; merge them | either |
| change the settings of the repository, the rulesets, the security settings, the badge entry, give or take access | admin | the owner only (a personal repository has no role between write and owner) |
| read private vulnerability reports | admin or security manager | the owner only; see [SECURITY.md](SECURITY.md) for what is done when the owner is away |

Nothing else is needed: the CI keeps no secret that a person could lose (the repository has no Actions secret), the project has no domain name, and the licence (MIT) lets anyone who has the repository carry on.

If the **owner** is the one who cannot go on, the second maintainer carries on with write access as above. Taking over the settings, the private reports and the badge entry needs the owner's account to be handed over or the repository to be transferred (Settings → Transfer ownership, which GitHub's succession rules for an account allow); the owner keeps the arrangement for that in a place the second maintainer can reach. Moving the project to an organisation with two owners removes this single point; it is on the [roadmap](docs/roadmap.md).

Upstream BearSSL also has one author, and this fork follows it by hand ([docs/explanation-security-status.md](docs/explanation-security-status.md)).
