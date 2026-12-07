# Changelog

## 0.1.1
- Precision fixes after measuring on 9 public Lovable/Bolt-style repos: ignore shadcn chart.tsx CSS injection, test dirs for service_role, Supabase default grants on views/RLS tables, committed .env with only public values (now LOW), webhook mentions in comments, PEM header strings in code, validation messages containing "password", Supabase public demo key (iss=supabase-demo).
- Added regression fixtures to tests/run_tests.py.

## 0.1.0
- First version: scanner with 22 checks (secrets, public-bundle exposure, Supabase RLS, client-side auth, Stripe webhook, injection patterns), skill instructions, manual review checklist, fix-prompt guide, report template.
- Secret values are masked in all output, including code lines shown as evidence.
- Secrets inside a git-ignored `.env` are skipped on purpose.
- Known limits: reads source files only; SQL checks need the schema in `.sql` files; heuristic rules can produce false positives and miss logic flaws.
