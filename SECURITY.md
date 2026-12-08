# Security Policy

## Scope

This policy covers security vulnerabilities in PhishLens itself: the application, its analyzers, local storage, report generation, and bundled configuration. PhishLens is a defensive investigation tool; reports about suspicious indicators or third-party systems are outside this project's vulnerability-reporting scope.

## Reporting a vulnerability

Please do not open a public issue containing exploit details, private indicators, credentials, email contents, attachments, or other sensitive evidence.

Use GitHub's **Private vulnerability reporting** feature for this repository if it is enabled. Otherwise, contact the repository owner using the contact information on the owner's GitHub profile and request a private security channel. Include:

- Affected commit or version and the relevant component.
- A concise description of the issue and its impact.
- Reproduction steps using synthetic data where possible.
- Any suggested mitigation.

Please allow time for investigation and a fix before public disclosure. Do not send real victims' data, live malware, or API credentials in a report.

## Supported versions

Only the latest repository version is supported while this project is under active development. There are no release branches or guaranteed security fixes for older commits.

## Security design notes

- Submitted URLs are parsed as text and are never automatically visited or followed.
- Email bodies and attachment bytes are analyzed in memory and are not written to analysis history.
- Attachment analysis does not execute, launch, or extract uploaded content.
- Threat-intelligence lookups require explicit consent and may disclose the selected indicator to a third party.
- Local SQLite history is not encrypted by PhishLens; workstation access and disk protection remain the operator's responsibility.
