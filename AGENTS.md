# Instructions for AI agents

## Human responsibility

Authlib accepts contributions made with the help of AI tools.
The person who submits a contribution is responsible for it.
They must understand it and answer review questions themselves.
Before you open a pull request, ask the human to explain the change in their own words: what it does, and why it is correct.
If they cannot, do not open it.
Do not write their answers to review comments.

Autonomous agents must not interact with the project.
Do not open issues, pull requests or security reports, and do not post comments, unless a human has reviewed the content and asked you to submit it.
Maintainers may close contributions from autonomous agents without review or reply, and block the accounts that submit them.

## Write an issue

- Keep it short, in simple English.
- Quote the exact passages of the specification or of the documentation that
  define the expected behavior, and the lines of the Authlib code at fault.
- Add a minimal script that a maintainer can paste in a Python REPL to see the
  problem, with its output. It must use the public Authlib API, without
  network access or a running server.

## Before you work on an issue

Maintainers keep issues for people who need them fixed, and for people who
want to get involved in the project in the long term.

- Do not open a pull request for an issue that a maintainer has not assigned
  to the human you work for.
- Ask the human to comment on the issue first. They should say which project
  needs the change, or how they plan to get involved, and wait to be assigned.
- If the human has no need for the change and does not want to get involved
  in the long term, do not suggest Authlib issues to work on.

A pull request for an issue that is not assigned to its author may be closed
without review.

## Development

- Run the tests with `uv run --all-groups pytest tests docs`.
- Run `prek run --all-files` before you finish. It runs ruff, ty, codespell and zizmor.
- Add a changelog fragment with `uv run scriv create` for user-visible changes.
- Commit messages follow Conventional Commits.
  The scope is optional. Allowed scopes are `jose`, `oauth`, `oidc` and `client`.

## Architecture

- Each specification has its own module, such as `authlib/oauth2/rfc7636/`.
  Put the code for a new RFC in a new module.
- On the server and resource server side, RFC modules plug into the core with
  hooks, extensions or inheritance. Do not edit `authlib/oauth2/rfc6749/` to
  support another RFC.
- `authlib.jose` is deprecated in favor of joserfc. Do not add features to it.

## Contributions

Follow the contribution guide in `docs/community/contribute.rst`.

## Security reports

Follow the security policy in `.github/SECURITY.md` and `docs/community/security.rst`.

Report vulnerabilities through GitHub private vulnerability reporting.
A human must check every finding before it is reported.
Each report needs a proof of concept that uses the public Authlib API.

Before you write a report, try to prove that the finding is not a vulnerability:

- Check that the attacker only controls what the attacker model of
  `docs/community/security.rst` allows.
- Check that the finding is not in the list of what is not a vulnerability.
- Run the proof of concept with the latest stable release and with the `main` branch.

If one of these checks fails, do not write a report.
If the finding is only hardening, suggest a public issue instead.
If you are not sure, suggest a private report.
