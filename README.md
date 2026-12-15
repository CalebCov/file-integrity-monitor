# file-integrity-monitor

A command-line tool that records SHA-256 hashes of a folder's files, then
reports which files were **added**, **modified** or **deleted**. The baseline
is signed with HMAC, so editing a file *and* the baseline to match is detected.

> **Status:** work in progress. Full documentation arrives with the final commits.

## Scope and honesty
This tool is a learning and portfolio project. It can support a file-integrity
control, but it does **not** make anyone compliant with PCI DSS or any other
standard.

## Requirements
- Python standard library only, no network access.
- Developed on Python 3.14. Supported versions will be listed once CI covers them.

## License
MIT. See [LICENSE](LICENSE).
