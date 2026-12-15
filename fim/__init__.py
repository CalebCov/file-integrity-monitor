"""file-integrity-monitor: detect added, modified and deleted files,
with an HMAC-signed baseline so tampering with the baseline is caught."""

# Single source of truth for the version. The CLI and reports will import it.
__version__ = "0.0.1"
