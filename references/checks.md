# Automated checks (scripts/scan.py)

Each check is heuristic. Always confirm by reading the file. Severity reflects the damage if the finding is real.

## Secrets (critical/high)
| id | Looks for | Why |
|---|---|---|
| secret-aws | `AKIA` + 16 chars | cloud account takeover, bills |
| secret-stripe-live | `sk_live_` / `rk_live_` | charges, refunds, customer data |
| secret-openai | `sk-...` long keys (OpenAI/Anthropic style) | stolen keys are abused within hours |
| secret-github | `ghp_`, `gho_`... | repository access |
| secret-slack | `xox...` | workspace access |
| secret-google | `AIza...` | medium: may be a restricted public key |
| secret-private-key | `BEGIN ... PRIVATE KEY` | impersonation |
| supabase-service-role-jwt | JWT whose decoded role is `service_role` | bypasses every RLS rule |

Secrets inside a `.env` file that is git-ignored are skipped on purpose, since that is where they belong. The `anon` Supabase key is public by design and is never reported.

## Public bundle exposure
| id | Looks for | Why |
|---|---|---|
| client-env-secret | `VITE_/NEXT_PUBLIC_/REACT_APP_/EXPO_PUBLIC_` variables whose name contains SECRET, SERVICE_ROLE, PRIVATE, PASSWORD | everything with these prefixes ships to the browser |
| service-role-in-client | `service_role` in code outside api/functions/server/supabase folders | front-end code is public |
| env-not-ignored | `.env*` present without a matching `.gitignore` rule | secrets get pushed to GitHub |

## Supabase / Postgres (SQL files)
| id | Looks for | Why |
|---|---|---|
| rls-missing | `create table` in public schema with no `enable row level security` anywhere in the SQL | the table is open through the public API |
| rls-disabled | `disable row level security` | same |
| rls-policy-open-write | policy `using (true)` / `with check (true)` for all/update/delete | RLS on but meaningless |
| rls-policy-open-read | same for select/insert | fine for public content, dangerous for personal data |
| rls-grant-anon | grants of write permissions to `anon` | internet-wide write access |

Limit: only SQL files in the project are read. If the database was configured in the Supabase dashboard and never exported, the scanner cannot see it. Ask the user to export the schema or check Authentication > Policies.

## Application code
| id | Looks for | Why |
|---|---|---|
| client-side-auth | `localStorage.getItem('isAdmin'/'role')` | editable by any visitor |
| stripe-webhook-unverified | file mentions Stripe webhook but never verifies the signature | fake "payment succeeded" events |
| sql-injection | SQL keywords joined with `${}`, `+` or f-strings inside a query call | attacker-controlled SQL |
| xss-dangerous-html | `dangerouslySetInnerHTML`, `.innerHTML =` | script injection |
| eval-usage | `eval(`, `new Function(` | code injection |
| cors-wildcard | `Access-Control-Allow-Origin: *` | any site can call the API |
| hardcoded-password | `password = "..."` (placeholders ignored) | visible to anyone with the code |
| tls-verify-off | `rejectUnauthorized: false`, `verify=False` | interceptable connections |
