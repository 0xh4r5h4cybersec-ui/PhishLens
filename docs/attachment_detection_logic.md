# Attachment Detection Logic (Phase 5)

The attachment analyzer accepts bytes and a submitted filename. It enforces a 25 MB input limit, hashes data in memory, identifies types using `python-magic` plus format signatures, and returns metadata without storing the original bytes. It never executes a file or launches an application. The `python-magic` wrapper requires the system `libmagic` library; this environment already provides it.

| Check | What it detects | Why it matters | False positives / analyst follow-up |
|---|---|---|---|
| Filename | Path components, control characters, multiple extensions | Names can mislead a user or trigger path handling flaws | Mail gateways may preserve directories; only the basename is considered and it is never used as a path |
| Extension | Supported type, active-content extensions, document-like multi-extension names | Executables and scripts can run active content; legacy Office files can contain macros; hidden extensions can disguise them | `.html`, `.js`, `.doc`, and `.xls` have legitimate uses; verify whether the sender was expected to provide them |
| Signature and MIME | Magic bytes, PE headers, PDF markers, OLE and ZIP signatures | File contents can contradict the user-supplied extension | Polyglots and malformed files exist; signature identification is best-effort and not a parser verdict |
| Extension mismatch | Filename's expected family differs from detected family | Renaming can conceal executable or active content | Legacy Office types are ambiguous from OLE signature alone; result states that limitation |
| Hashes | MD5, SHA-1, and SHA-256 | Stable identifiers support internal case correlation and approved reputation lookups | MD5 and SHA-1 are compatibility identifiers, not safe integrity guarantees; SHA-256 is the preferred identifier |
| PDF metadata | Header version, EOF marker, count of page markers in a bounded prefix | Gives lightweight format context without rendering the document | Markers can be absent or forged; counts are approximate and do not prove validity |
| Archive metadata | Entry count, declared expanded size, unsafe member paths, extreme compression ratios | Identifies path traversal and potential decompression bombs before any extraction | Central-directory metadata can itself be malformed; no contents are decompressed or written |
| YARA | Optional caller-selected local rules over bytes in memory | Local signatures can match known patterns without sending files externally | Rules can be overbroad or stale; a match is a lead, and unavailable/errors are not clean results |
| ClamAV | Optional local `clamscan` over standard input | Provides an additional local signature engine | Requires an installed engine and current local definitions; clean means no signature matched, not that the file is safe |

## Optional scanner behavior

`analyze_attachment(..., yara_rules_path="rules/custom_rules.yar")` requests YARA. Install the optional `yara-python` package in `.venv` to enable it. The bundled rule is a training heuristic for HTML form/password-related text, not a malware signature.

`analyze_attachment(..., run_clamav=True)` requests ClamAV. It invokes `clamscan` with an argument list (no shell) and sends bytes over standard input, with a 15 second timeout. It does not create a temporary sample file. A scan error or unavailable tool is clearly distinguished from a clean result.

Do not put live malware samples, private attachments, or organization-specific rules containing confidential indicators in the public repository.
