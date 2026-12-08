# MITRE ATT&CK Evidence Mapping

PhishLens ships a small local mapping catalog at `rules/mitre_attack_mappings.v1.json`. It is pinned to the MITRE ATT&CK Enterprise dataset **20.1** (released 2026-11-05) and uses official technique references. The app does not fetch ATT&CK content at runtime. Verify the catalog against the [MITRE version history](https://attack.mitre.org/resources/versions/) and [official ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data) when updating it.

## Mappings and evidence gates

| Technique | Required evidence | Confidence |
|---|---|---|
| T1566.002 Spearphishing Link | Email finding for a displayed-link mismatch or hidden hyperlink. The finding itself is evidence that a URL/link was present. | Medium |
| T1056.003 Web Portal Capture | Static page source has a password input and a form posting to a different registrable domain than the supplied page context. | Medium |
| T1566.001 Spearphishing Attachment | A local case explicitly links an email analysis with an attachment analysis; the email has a lure indicator and the attachment has a macro or PDF active-content finding. | Low |

Cross-analysis mappings rely on the analyst's case association. PhishLens does not establish that a file arrived with a particular email. All mappings are technique-relevance hypotheses, not proof of adversary activity, attribution, or maliciousness. Missing mappings do not indicate safety.

Each mapping reports technique ID/name, tactic, explanation, supporting finding title and evidence, confidence, MITRE reference, dataset version, and PhishLens mapping version. The dashboard and JSON/CSV/HTML reports carry these fields.

## Updating the catalog

1. Check the current Enterprise ATT&CK version from MITRE.
2. Review each technique's official page and keep the cited tactic/name aligned with that release.
3. Change `dataset_version` and `dataset_released` only after validation.
4. Increment `mapping_version` when a rule, rationale, or evidence gate changes.
5. Add offline tests that prove both positive evidence combinations and near-miss negative cases.
6. Do not broaden a mapping to generic suspicion words or risk scores alone.
