# Two-tier inference (library, opt-in)

This is library policy only. The caller supplies a first-pass client and an
escalation client. Default `triage()` is unchanged. The CLI, shadow reader,
SIEM loop, analyst view, and Chat tools do not call this path.

`two_tier_triage` in `src/triton_triage/two_tier.py` runs the existing triage
pipeline for each tier, so the injection guard, schema check, ATT&CK
validation, and fail-closed rules apply to both.

## Sequence and resource limits

Tiers run one after the other. The first-pass client handles every alert that
is eligible for a model call. The escalation client is called at most once per
alert, and only after a successful first pass that meets a criterion below.

The caller may pass an `EscalationLimit` to bound how many escalation calls a
batch may make. If an alert needs a second opinion and the limit is spent, the
outcome is `needs_human`. The first-pass object is kept for review. It is not
treated as a finished two-tier verdict.

Hard injection hits and alerts over the injection work cap are not sent to
either client. Those results stay `ok: false`, `needs_human: true`, and
`result: null`.

## Escalation criteria

A successful first pass is sent to the escalation client when any of these
hold:

| Reason | When it fires |
| --- | --- |
| `high_or_critical_severity` | The first-pass severity is `high` or `critical`, or the alert itself carries `severity` `high` or `critical`. |
| `low_confidence` | First-pass confidence is missing, not a finite number from 0 to 1, or below 0.8. |
| `disputed` | The first-pass verdict is `suspicious`. |
| `deception_sensor` | A Chimera `deception.*` alert other than `deception.sensor.health`, or a configured decoy source (`decoy`, `deception` by default). |

A confident benign first pass with low or medium severity, and with none of
the reasons above, stays on the first-pass tier. `deception.sensor.health`
does not escalate by itself.

Soft analyst wording (`analyst_text_review`) still goes through first-pass
triage. Confidence is capped, so `low_confidence` usually escalates it. The
second tier cannot clear that guard or the `needs_human` flag it raises.

## Failures

If either tier is unavailable, times out, raises, or returns an invalid
result, the outcome is `needs_human` and `result` is null. A guessed verdict
is not returned.

If the first pass fails, the escalation client is not called.

If escalation fails, the first-pass verdict is not used as a fallback. The
first-pass object remains on the result for audit, and the shipped `result`
is null.

## Disagreement

The tiers disagree when verdict or severity differs.

Disagreement always sets `needs_human`. The shipped verdict is the more
severe of the two (`benign` < `suspicious` < `malicious`). The shipped
severity is the higher of the two. Confidence is the lower of the two finite
values. A more lenient second opinion does not downgrade the alert.

When the tiers agree, the escalation result is shipped. `needs_human` stays
true if either tier required a human, if any guardrail fired, or if the
agreed verdict is not a confident benign.

## Recorded fields

Each result records:

- `tier`: `first_pass`, `escalation`, or `none` when no verdict is shipped
- `escalated`: whether the escalation client was called
- `escalation_reasons`: which criteria fired
- `disagreement`: whether verdict or severity differed
- `first_pass` and `escalation`: the per-tier triage objects, when those tiers ran

## What this does not do

It does not configure a service, choose a model, or route production alerts.
Wiring this policy into a running process is a separate change.
