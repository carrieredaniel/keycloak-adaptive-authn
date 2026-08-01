# Location Risk Policy

The `Init location` evaluator resolves the login location before authentication. For simple 3-level conditions, a known country outside the configured LOW-risk list shifts the final combined level exactly one step upward.

## Simple 3-level policy

First, the risk engine combines all evaluator evidence into a raw simple level. The country policy then produces the effective level used by the authentication-flow condition:

| Raw combined level | Configured LOW-risk country | Country outside the configured list |
| --- | --- | --- |
| `LOW` | `LOW` | `MEDIUM` |
| `MEDIUM` | `MEDIUM` | `HIGH` |
| `HIGH` | `HIGH` | `HIGH` |

This makes the behavioral conditions identical for domestic and foreign logins while applying a deterministic one-level penalty abroad. `HIGH` remains capped at `HIGH`.

The shift applies only to **simple 3-level** conditions. Advanced 5-level conditions are not changed by this policy.

## Evaluator evidence and unknown locations

All successfully detected countries return the same `SMALL` baseline evidence from `InitLocationRiskEvaluator`. The country classification is applied later by the simple risk-level condition, so a foreign country is not counted both as extra log-odds evidence and as a categorical shift.

| Detected location | Evaluator score | Categorical shift |
| --- | --- | --- |
| Country is in the configured LOW-risk list | `SMALL` | None |
| Known country outside the configured list | `SMALL` | One simple level upward |
| Location or country is unknown | `MEDIUM` | None |
| GeoIP lookup fails | `MEDIUM` | None |

An unknown location is not assumed to be foreign. It retains the conservative `MEDIUM` evaluator evidence from the earlier policy, after which all evidence is combined normally.

## Configuration

Configure the evaluator under **Realm settings → Risk-based policies → Init location** using the **LOW-risk countries** field. In practice, this list defines the countries that do not receive the simple-level shift.

- Realm attribute: `adaptive-evaluator-low-risk-countries-InitLocationRiskEvaluator`
- Format: comma-separated country names or codes
- Matching: case-insensitive; surrounding whitespace is ignored
- Default: `NL, Netherlands, The Netherlands, Nederland`
- Blank or missing realm attribute: the default is used

Use values returned by the configured GeoIP provider. The built-in providers normally return full English country names, so a configuration might look like:

```text
Netherlands, The Netherlands, Belgium, Germany
```

`ipapi.co` can return `THE NETHERLANDS`; matching is case-insensitive, so the default
`The Netherlands` entry covers that provider value.

All known countries not listed here receive the one-level simple risk shift. There is no separate list of MEDIUM- or HIGH-risk countries.

## Expected logging

For a foreign login, the condition logs both the raw and effective level. For example:

```text
Applying foreign-country simple risk shift: raw=LOW, effective=MEDIUM
Risk Level Condition (MEDIUM) matches foreign-country policy: raw=LOW, effective=MEDIUM
```

For configured LOW-risk countries, normal risk-level logging remains in effect and no shift message is emitted.

---

*Last updated: 2026-08-01*
