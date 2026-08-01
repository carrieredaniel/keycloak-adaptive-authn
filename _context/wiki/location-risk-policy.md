# Location Risk Policy

The `Init location` evaluator resolves the login location before authentication and assigns risk based on the detected country.

## Outcomes

| Detected location | Evaluator score | Simple risk level |
| --- | --- | --- |
| Country is in the configured LOW-risk list | `SMALL` | `LOW` |
| Country is not in the configured list | `MEDIUM` | `MEDIUM` |
| Location or country is unknown | `MEDIUM` | `MEDIUM` |
| GeoIP lookup fails | `MEDIUM` | `MEDIUM` |

`LOW` is a final simple risk level rather than a `Risk.Score` enum value. The evaluator therefore returns the internal `SMALL` score for configured LOW-risk countries.

## Configuration

Configure the evaluator under **Realm settings → Risk-based policies → Init location** using the **LOW-risk countries** field.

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

All countries not listed here remain `MEDIUM`; there is no separate list of MEDIUM-risk countries.

---

*Last updated: 2026-08-01*
