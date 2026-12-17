# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.9.x   | :white_check_mark: |
| < 1.9   | :x:                |

## Reporting a Vulnerability

If you found security bugs, please **do not send a public issue or patch**.
Report them through [GitHub private vulnerability reporting](https://github.com/authlib/authlib/security/advisories/new).

Or, you can use the [Tidelift security contact](https://tidelift.com/security).
Tidelift will coordinate the fix and disclosure.

You may use AI tools to find or describe an issue. In all cases:

1. A human must check the finding before it is reported.
2. The report must include a proof of concept that uses the public Authlib API.
3. The report must explain what an attacker can do, and under which conditions.
4. The proof of concept must reproduce the issue with the latest stable release or with the `main` branch. Say which.
5. The proof of concept must set up the application as the documentation shows, or as a reasonable application would do. Say which. It must show separately what the application does and what the attacker sends.
6. The issue must be possible with the [attacker model](https://docs.authlib.org/en/latest/community/security.html#attacker-model), and must not be in the list of what is [not a vulnerability](https://docs.authlib.org/en/latest/community/security.html#not-a-vulnerability).

Reports that do not follow these rules may be closed without reply.

Hardening, where no attack works against an application that follows the documentation, goes in a public issue. If you are not sure that an issue is only hardening, report it privately.

Read the full [security policy](https://docs.authlib.org/en/latest/community/security.html).
