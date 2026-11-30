# Correlation rules and confidence levels

MALHOUND correlates static findings and runtime events into hypotheses.
A hypothesis is an **indicator with provenance**, never a verdict: no
family attribution, no scoring, no "malicious" label. Analysts confirm or
reject; the engine never does.

## Confidence vocabulary

| Level | Minimum evidence combination |
| --- | --- |
| `indicator` | Static capability only (an import, a string), OR runtime events in a rule-related category whose observed arguments match **no** static indicator. A static import alone is never above `indicator`. |
| `corroborated` | At least one **observed** runtime event in a rule-related category whose arguments match a static indicator (same registry key / same file path / same address), with exactly one distinct matched argument value. |
| `strong` | Observed runtime events whose arguments match static indicators, with at least **two** distinct matched argument values (e.g. both the persistence key and the dropped file path were observed). |

Argument matching is exact after lowercasing: an event argument string
of at least five characters that appears in the sample's extracted
static strings. Category-level agreement alone never raises confidence
above `indicator` (an unrelated `file` event does not corroborate a
networking hypothesis, and a file event whose path appears nowhere in
the sample does not corroborate a persistence one).

Correlation is scoped to **one dynamic run** (MH1-EVD-005): the latest
completed run by default, or an explicit run. Events from other runs
never leak in; runs are compared only through the explicit diff
feature.

Coverage caveat, stated on every runtime-backed hypothesis:
instrumentation coverage is never complete, so absence of further
events is not evidence of absence.

## Evidence references

Every evidence row references a real, resolvable record:

- `finding` — the imports finding that carries the capability.
- `runtime_event` — the actual observed event row (with the matched
  argument recorded in the detail, or an explicit note that no argument
  matched).
- `analysis_run` — on `contradicting` evidence: the scoped run, when
  its hook summary shows the relevant telemetry was attached and no
  events in the rule's categories were observed. This counts against
  the indicator within that run only (coverage is never complete) and
  never lowers confidence by itself. On `missing` evidence: the scoped
  run, when it showed no events and either its hooks for those
  categories failed to attach (the limitation is stated) or no hook
  summary was recorded.
- `sample` — on `missing` evidence when no dynamic run exists yet: the
  scope of the (empty) search.

## Analyst states and re-correlation

`confirmed` / `rejected` / `needs_investigation` are set **only** by the
analyst. Re-correlation runs under a new `correlation_run_id` and
recomputes from current evidence: a hypothesis whose content changed is
replaced by a new version, the old version kept with `superseded=1`;
analyst-set states are carried to the new version. An identical
re-correlation creates no new version.
