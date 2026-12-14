# Fortmilo Security Observatory

Fortmilo Security Observatory is a sandbox-first Salesforce security evidence product. It observes posture and stores bounded evidence; it does not automatically remediate customer configuration. This repository contains Salesforce source metadata, Apex and Lightning Web Components, automated tests, and local validation tooling.

This is a public source snapshot, not an AppExchange listing, production certification, or claim of Salesforce security-review approval.

## Installation

Prerequisites are Salesforce CLI (`sf`), Node.js 20 or newer, npm, and a disposable Salesforce sandbox on API 67.0 or newer. The deploying user needs metadata deployment access and permission to run Apex tests. Follow the [clean-org installation guide](docs/setup/clean-org-install.md) for setup, OAuth requirements, local checks, and source deployment commands.

The project retains Fortmilo namespace references required by its self-callout metadata. Follow the [clean-org installation guide](docs/setup/clean-org-install.md) to validate a disposable sandbox deployment.

## Security and data handling

The application observes security posture and stores sanitised evidence; it does not automatically remediate customer configuration. This source snapshot has not completed all Apex, independent scanner, clean-org installation, package upgrade, or operator-smoke validation gates. Do not treat it as production-certified or use a production org for initial validation. Do not commit authentication files, tokens, credentials, or customer evidence.

## Licence

Fortmilo-authored source is freely available for use, modification, and distribution under the Apache License 2.0; see LICENSE. SBS-derived text remains subject to CC BY-SA 4.0 attribution and share-alike terms. See NOTICE for third-party boundaries.

## Contact

For public enquiries, contact [info@fortmilo.co.uk](mailto:info@fortmilo.co.uk).
