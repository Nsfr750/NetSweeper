# Security Policy

## Responsible use

NetSweeper is a **defensive security assessment** tool. It must be used
**exclusively on networks and systems for which you hold explicit and
documented authorization**. Unauthorized scanning of third-party systems may
violate national and international laws.

The application requires an explicit authorization confirmation before every
scan. That confirmation is a reminder control: legal responsibility for use
remains with the operator.

## Supported versions

| Version | Supported           |
| ------- | ------------------- |
| 1.2.x   | :white_check_mark:  |
| 1.1.x   | :white_check_mark:  |
| 1.0.x   | :x:                 |

## Reporting a vulnerability

If you discover a security vulnerability in NetSweeper (for example in rule
file parsing, report handling or banner processing), please report it
**privately**:

- **Email:** [info@tuxxle.org](mailto:info@tuxxle.org)
- **Suggested subject:** `[SECURITY] NetSweeper — <brief description>`

Please **do not open public issues** for security vulnerabilities.

### What to include in the report

- Description of the vulnerability and its potential impact
- NetSweeper version, operating system and Python/PySide6 version
- Steps to reproduce the issue (proof of concept if possible)
- Any mitigation suggestions

### What to expect

- Receipt confirmation within a few business days
- Assessment of the report and communication of the outcome
- If confirmed, a patch and a notice in the [CHANGELOG](../CHANGELOG.md)
- Credit to the reporter (unless anonymity is requested)

## Notes on the tool's security

- The UDP probes sent are read-only / "presence ping" requests of their
  respective protocols (e.g. SNMPv1 GetRequest of `sysDescr` with community
  `public`, DNS queries, NTP, RMCP/ASF ping). No write operations are attempted.
- Probing TLS connections intentionally disable certificate verification
  (`CERT_NONE`): this is needed to read the banner of services with
  self-signed certificates. Collected data is not validated as trusted.
- Rules JSON files are validated (size ≤ 1 MB, ≤ 1000 rules per
  section, regexes compiled safely, field length limits).
- Exported results (JSON/CSV/HTML) contain banners and metadata of scanned
  systems: treat them as sensitive information and store them securely.
