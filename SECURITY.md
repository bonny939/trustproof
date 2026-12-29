# Reporting a security issue

If you suspect a vulnerability in TrustProof or an exposure of customer data, email [Bonface Musila Maingi](mailto:bonfacemusila56@gmail.com?subject=TrustProof%20private%20security%20report) privately. Use **TrustProof private security report** as the subject. Please avoid public issues, discussions and pull requests until a fix or disclosure plan is agreed.

## What to include

- Affected version or commit, operating system and component, such as the CLI, hosted application or report viewer.
- Expected behavior, observed impact and the minimum conditions needed to see it in an isolated environment you control.
- A short, sanitized example with synthetic records and a way to contact you.

Do not attach real reports, HAR files, tokens, private keys, cookies, customer names or production URLs. If sensitive material is essential, ask for a secure transfer method first. If a credential is already exposed, revoke or rotate it at its issuer and notify the affected owner promptly. Removing a file from the latest commit leaves older copies in Git history.

## Scope and handling

Use systems you own or have explicit permission to test. Stop if you encounter another person's data. Do not access more records to demonstrate impact. Findings about a third-party application belong with its owner.

Maintainers review reports privately, assess affected versions and coordinate fixes and disclosure with the reporter. There is no guaranteed response time or bounty. For active incidents, follow your organization's incident process immediately.

The current main branch is the maintenance target during the pilot. Older snapshots and preview branches have no guaranteed backports. For ordinary bugs and feature requests, see [Contributing](CONTRIBUTING.md).
