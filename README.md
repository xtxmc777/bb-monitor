# bb_monitor

## Provider shadow evidence

`provider_shadow.py` is a local-only, summary-only transport for the six
reviewed sources in `provider_shadow_sources.json`. It is deliberately not
called by `monitor.sh` or GitHub Actions. It requires the exact clean
`/home/mich45/bb-toolkit` pin
`1040a949fe908483811f967bd7eab928bae6e7b3` and an absolute private
`--evidence-root` outside both repositories. It does not write raw bodies or
normalized snapshots, compare runs, change production state, or emit alerts,
events, onboarding records, or recon work.

The reviewed registry pins all six sources to their explicit v2 schema
variants and `bb-provider-normalize-v2`. The normalizer runs as the fixed
`/usr/bin/python3 -I -B` command; there is no version detection or fallback.

Every successful receipt is labelled `normalized_validation_only`:
`NORMALIZED` means only transport, parsing and validation succeeded. This
slice has no durable accepted snapshot and therefore no cross-run delta
semantics.

Receipts also separate the physical upstream (`upstream_id`) from the logical
platform/catalog feed (`logical_provider`). These are untrusted health and
provenance dimensions only; the existing provider identity and authority
contract is unchanged.
