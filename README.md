# Moon Vibe Guard

A security check for apps built with AI (Lovable, Base44, Bolt, Replit, Cursor, Claude Code, v0). It finds the mistakes AI builders commonly leave behind, explains them in plain language, and writes a **copy-paste fix prompt** for every issue so you can fix them from inside the tool you used to build the app.

Version 0.1.1 · Requires Python 3.8+ (standard library only, nothing to install)

## What it checks
- Leaked keys (AWS, Stripe live, OpenAI/Anthropic-style, GitHub, Slack, Google, private keys, Supabase `service_role`)
- Secrets exposed to the browser (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` variables)
- `.env` files not protected by `.gitignore`
- Supabase tables with no Row Level Security, policies that allow everyone (`using (true)`), broad grants to `anon`
- Admin/role checks stored in `localStorage`
- Stripe webhooks that never verify the signature
- SQL injection, XSS, `eval`, open CORS, hardcoded passwords, disabled TLS checks

Full list and reasoning: `references/checks.md`. Hand review checklist (authorization, payments, auth flow): `references/manual-checks.md`.

## What it does not do
It is a code review with automated checks, **not a penetration test**. It reads source files only; it does not test your live site and cannot see settings you changed only in a dashboard. "No issues found" means "none found by these checks", not "secure". Treat every finding as something to verify.

## Quick start (Claude Code)
1. Copy this folder to `~/.claude/skills/moon-vibe-guard` (all projects) or `<your-project>/.claude/skills/moon-vibe-guard` (one project).
2. Open Claude Code in your project and say: "Check my app for security problems" (or "is my app safe to launch?").
3. Claude runs the scanner, verifies each result by reading your code, and gives you a report with fix prompts.

Using the scanner alone (no AI needed):
```
python3 scripts/scan.py /path/to/your/app --format md --out report.md
python3 scripts/scan.py /path/to/your/app --fail-on high   # exits 1 if high/critical issues exist (for CI)
```

## If your app lives only inside Lovable / Base44 / Bolt
Connect or export it to GitHub (or download the code) first, because the check reads the project files. Then point the skill at that folder.

## If a real secret was exposed
Rotate it at the provider first (Stripe, AWS, Supabase, OpenAI...). Deleting it from the code is not enough: it may already be copied or still sit in your git history.

## Tested how
`tests/run_tests.py` builds a fake vulnerable app and a fake safe app (all secrets are made-up values) and checks that the scanner finds the 15 planted issues, makes no false alarms on the safe app, and never prints a full secret. See `examples/test-results.md`. These are synthetic tests: they prove the checks work on the patterns they target, not how many real-world problems are caught. The scanner was also run on 9 public Lovable/Bolt-style repositories to remove false alarms; not every remaining finding was verified by hand, so no accuracy percentage is claimed.

## Files
```
SKILL.md                 instructions for Claude
scripts/scan.py          the scanner
references/              checks, manual review list, fix-prompt guide
assets/report-template.md
examples/                sample report, test results
tests/run_tests.py
CHANGELOG.md
```

## License
Not yet chosen. Until a license file is added, all rights are reserved by the author.
