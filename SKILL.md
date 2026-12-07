---
name: moon-vibe-guard
description: Security audit for apps built with AI app builders or AI coding tools (Lovable, Base44, Bolt, Replit, Cursor, Claude Code, v0). Finds leaked API keys, Supabase tables without Row Level Security, client-side-only admin checks, unverified Stripe webhooks and injection risks, then explains each finding in plain language and writes copy-paste fix prompts for the app builder. Use whenever the user wants to check, audit, review or secure an app they built with AI, asks "is my app safe", is about to launch or take payments, mentions RLS, leaked keys, or a vibe-coded project, even if they never say the word "security".
---

# Moon Vibe Guard

Many people building apps with AI are not programmers. The AI builds something that works in a demo and quietly skips the security basics. Your job is to find those gaps and explain them so a non-technical founder can fix them, ideally by pasting a prompt back into the tool they used to build the app.

## Workflow

1. **Get the code.** Ask for the project folder, or a GitHub export. If the app only lives inside Lovable/Base44/Bolt, tell the user to connect or export it to GitHub (or download the code) first, since this audit reads source files. Do not probe or attack any live website; only review code the user owns.
2. **Run the scanner** (deterministic, no dependencies):
   `python3 <skill-dir>/scripts/scan.py <project-dir> --format json`
   It checks leaked secrets, secret-looking public env vars, `.env` handling, Supabase RLS in SQL files, client-side admin checks, Stripe webhook verification, SQL injection and XSS patterns. The list of checks and the reasoning behind each is in `references/checks.md`.
3. **Verify every finding by opening the file.** The scanner is heuristic. Remove false positives (for example a Supabase `anon` key is meant to be public, a Google Maps key may be restricted by domain). Say plainly which findings you dropped and why.
4. **Do the manual review the scanner cannot do.** Read `references/manual-checks.md` and look at how login, roles, API routes and payments actually work. Business logic and authorization flaws are where AI-built apps most often fail and no regex finds them.
5. **Write the report** using `assets/report-template.md`. Write in the user's language (reply in Thai if they write Thai). Order by severity, give the real-world consequence in one sentence, and include the fix prompt for each issue. Use `references/fix-prompts.md` for wording patterns, and tailor prompts to the builder the user mentioned.
6. **Offer to fix.** If you have write access to the repo, offer to apply the fixes and wait for a yes before changing files. After fixing, re-run the scanner and report the before/after counts.

## Handling secrets

If a real secret is exposed, the urgent action is to **rotate it** at the provider. Removing it from the code is not enough because it may already be copied or sit in git history. Say this first, before anything else in the report. Never print a full secret back to the user; the scanner already masks values, keep it that way.

## Being honest about limits

This is a static review plus a checklist. It is not a penetration test. When nothing is found, say "no issues found by these checks", never "your app is secure". State what was not covered (live configuration, third-party dashboards, anything not in the code you were given). Do not invent findings to look thorough and do not hide real ones to look reassuring.

## Files

- `scripts/scan.py` — the scanner (`--format md` gives a ready-made report, `--fail-on high` for CI)
- `references/checks.md` — every automated check and why it exists
- `references/manual-checks.md` — what to review by hand
- `references/fix-prompts.md` — how to write fix prompts for non-technical users
- `assets/report-template.md` — report structure
