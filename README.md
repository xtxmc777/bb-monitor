# bb_monitor

## Provider shadow evidence

`provider_shadow.py` is a local-only, summary-only transport for the six
reviewed sources in `provider_shadow_sources.json`. It is deliberately not
called by `monitor.sh` or GitHub Actions. It requires the exact clean
`/home/mich45/bb-toolkit` pin
`89fc2e832bff85d178bb89694f60055d3e8b443f` and an absolute private
`--evidence-root` outside both repositories. It does not write raw bodies or
normalized snapshots/results, compare runs, change production state, or emit
alerts, events, onboarding records, or recon work.

The reviewed registry pins all six sources to their explicit v2 schema
variants and `bb-provider-normalize-v2`. It also pins an explicit normalization
contract: the five Arkadiyt partitions use
`provider_normalization_result_v1` through `bb-provider-normalize-result`,
while ProjectDiscovery uses `normalized_source_snapshot_v1` through the legacy
`bb-provider-normalize` catalog path. Both run as fixed
`/usr/bin/python3 -I -B` commands; there is no version detection or fallback.

Evidence and run manifests use explicit schema v2 under `v2/runs/`. They split
transport (`FETCHED`/`SOURCE_UNAVAILABLE`), normalization (`NOT_RUN`,
`COMPLETE_CANDIDATE`, `INCOMPLETE_CANDIDATE`, `FORMAT_DRIFT`, `REJECTED`,
`EXECUTION_FAILED`) and decision (`NOT_EVALUATED`/`HOLD`) axes. A complete
candidate is validation-only and remains `NOT_EVALUATED`; an incomplete Result
is a valid candidate on `HOLD`, not a feed-wide reject. This slice has no
durable accepted snapshot and no cross-run delta semantics.

The pinned toolkit validator checks the full Result v1 schema, source identity,
hashes, accounting and completeness inside the private temporary directory.
Only a bounded receipt is published: program/observation/candidate/quarantine/
conflict counts plus closed quarantine and hold reason counts. Full Result
stdout, canonical candidate records, quarantine raw values/provenance,
conflict sides and record IDs are never copied to evidence.

Controlled provider rejects expose only the closed `reject_code` and optional
compatible `reject_subreason` produced by the pinned toolkit. Arbitrary or
multiline normalizer stderr is never published. `FORMAT_DRIFT`, runtime
failures and non-reject statuses keep both fields null. The run manifest adds
deterministic status, quarantine, conflict, hold and reject aggregates; these
local health summaries do not create acceptance, authority, alerts or deltas.

Receipts also separate the physical upstream (`upstream_id`) from the logical
platform/catalog feed (`logical_provider`). These are untrusted health and
provenance dimensions only; the existing provider identity and authority
contract is unchanged.
