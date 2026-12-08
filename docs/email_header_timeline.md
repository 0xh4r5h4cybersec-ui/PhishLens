# Email Received-Header Timeline

The email analyzer parses a capped set of supplied `Received` headers into the displayed source order, optional timezone-bearing date, reported `from`/`by` hosts, hostnames, IP addresses, and the raw header text. It does not reorder entries or contact DNS, mail servers, or reputation providers to validate them.

SMTP servers normally prepend each new `Received` header, so a message's header block is commonly newest-first. An attacker can forge headers below the trusted mail boundary. Analysts should identify the receiving organization's trusted gateway, treat headers added before that boundary as untrusted, and compare trusted entries with gateway logs. Parsed names and dates are claims from the supplied message, not independently verified facts.

Authentication-Results are similarly reported values. PhishLens does not independently validate SPF, DKIM, or DMARC. Missing or unparsable fields remain unknown.
