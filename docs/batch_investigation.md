# Batch URL and IOC Investigation

The batch analyzer accepts pasted indicators and bounded `.txt` or `.csv` inputs. Supported values include HTTP(S) URLs, domains, IPv4/IPv6 addresses, email addresses, and 32-, 40-, 64-, or 128-character hexadecimal file hashes. A CSV can have recognized indicator headers (`indicator`, `ioc`, `url`, `domain`, `email`, `hash`, or `value`); unrelated columns such as notes are skipped when a recognized header exists.

## Processing

1. Validate input type and byte limits.
2. Extract candidates from text and remove exact duplicates (URL paths remain case-sensitive).
3. Analyze each URL with the existing passive URL analyzer; analyze plain domains using URL heuristics while preserving their submitted type.
4. Validate the syntax of IPs, emails, and hashes. Syntax-only results carry no implication that the indicator is benign.
5. Summarize repeated domain strings, risk levels, invalid values, and the highest-scoring entries.

The default maximum is 100 submitted indicators and 2 MiB of UTF-8 input. Demo/local UI limits can be lower. Batch analysis never sends indicators to external services. Repeated domains represent text overlap only; they do not prove shared infrastructure ownership or campaign linkage.

## Exports

JSON and CSV exports defang indicators by default. CSV fields that begin with spreadsheet formula characters are prefixed to prevent formula execution when opened in common spreadsheet software. Users may opt out of defanging in the dashboard, so review exported content before sharing it. Batch outputs are held in the active Streamlit session and are not currently written to SQLite.

## Scoring limitations

URL/domain heuristics reuse existing finding weights and caps. Other supported IOC types currently receive syntax-only analysis and usually score Low. A low score, no findings, missing intelligence, or valid syntax does not mean an IOC is safe. The score is an estimate for analyst triage, not a verdict.
