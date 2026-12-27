"""exchangeprint - behaviour fingerprinting for Exchange Online message traces.

An email adaptation of the PLoB (Post-Logon Behaviour) approach, fed by the message trace events
the Splunk Add-on for Microsoft Office 365 collects: recipient rows -> messages -> sender /
domain / network / mailbox sessions -> signal-amplified fingerprint -> embedding ->
nearest-neighbour outlier / cluster hunting -> context-aware analyst.
"""

__version__ = "0.1.0"
