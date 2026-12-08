# Potential Case Correlation

`intelligence/campaign_correlation.py` compares indicators explicitly recorded in local case records. It can correlate exact shared URLs, domains, sender domains, IP addresses, email addresses, and supported file hashes. Domain and email comparisons are case-insensitive; URLs retain path/query case while normalizing scheme and host.

Every result is labeled **Potentially related cases** with low confidence. It includes the shared defanged indicator and the evidence/source-analysis reference recorded in each case. The implementation does not infer relationships from similar wording, proximity, a common hosting provider, or an IP lookup. It never assigns a campaign, owner, or attacker identity. A shared public DNS or hosting address alone cannot establish common ownership or causality.

Only local cases are considered. Public Demo does not persist or correlate cases. Analysts should verify whether a shared indicator is specific, current, and supported by independent telemetry before treating the relationship as operationally meaningful.
