# Security check report: [App name]

Date: [date] | Reviewed by: moon-vibe-guard + manual review | Files read: [n]

## Summary
[One paragraph in plain language: overall picture, the one or two things to fix first.]

| Critical | High | Medium | Low |
|---|---|---|---|
| [n] | [n] | [n] | [n] |

## Do these first
1. [Most urgent action, for example "Rotate the Stripe key"]
2. ...

## Findings
### 1. [SEVERITY] [Title in plain words]
- **Where:** `file:line` (or "Supabase table `x`")
- **What it means:** [Real-world consequence in one or two sentences.]
- **How sure we are:** Confirmed in code / Likely, needs a check in [dashboard]
- **Fix prompt (paste into your app builder):**
```
[Prompt]
```
- **You must do yourself:** [rotate key / check dashboard, or "nothing"]

## Findings removed after review
[Scanner hits judged to be false positives and why.]

## Not covered
[What this review did not look at: live settings, third-party services, runtime testing.]

## Re-check
After fixing, run the check again. Result: [before → after counts].

> This is a code review with automated checks. It cannot prove an app is secure.
