# Evidence contracts (schema family `qrt-trust/1.0`)
Files: `schemas/*.schema.json` (common + 10). Validator: `host/qrt_trust/schema.py` (stdlib subset; unsupported keywords raise, never ignored). Semantic rules: `host/qrt_trust/invariants.py`.

| Schema | Purpose |
|---|---|
| run_metadata | host/QEMU/guest config, files+sha256, clock domains, `interventions` (intended only; classifier must not read) |
| guest_event / host_event | one trace event; `timestamp` = clock_domain + raw(value,unit) + ns(int\|null)+ns_state; provenance required |
| vcpu_mapping | QMP tid vs host-trace tid, translation method/offset, verification state |
| sync_marker | host_tx→guest_rx→guest_tx→host_rx; each boundary timestamp or `unavailable` |
| interval | normalized [start_ns,end_ns), layer/subject/state, coverage observed/inferred/gap, boundary uncertainty (guaranteed\|empirical) |
| deadline_measurement | per-job times, response/lateness, observed_outcome PASS/FAIL/NOT_EVALUABLE |
| attribution_result | 7 classifications, evidence, interval refs, per-category bounds, quality, alternatives, abstention, lateness_contribution |
| qualification_verdict | observed_outcome / attribution / qualification / scope as independent fields; hashes; limitations |
| evidence_completeness | per-source presence, lost events, coverage, mapping/clock state, missing list |

Rules encoded: values are `measured|derived|synthetic|unavailable`; `unavailable` carries a reason and null (no defaults). `derived` provenance needs `derived_from`. QUALIFIED requires all six `evidence_basis` items = yes. UNKNOWN attribution needs `abstention_reason`. Scope must state not-a-hardware-certification. Semantic (invariants.py): outcome must match timestamps (FAIL never PASS; missing completion ⇒ NOT_EVALUABLE), no cross-clock-domain comparison, interval/bounds ordering, verdict outcome == measured outcome.
Synthetic fixtures live only in `tests/fixtures.py` and are labelled `provenance.state: synthetic`. Real records (`results/m0/{run_metadata,vcpu_mapping}.json`) are kept local for licence reasons.
