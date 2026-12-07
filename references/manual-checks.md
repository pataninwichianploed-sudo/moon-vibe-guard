# Manual review checklist

The scanner finds patterns. These problems are about logic, so read the code yourself. Spend your time here: this is where AI-built apps fail most often.

## 1. Authorization on every data path
- For each API route / server function / Edge Function: does it check **who** is calling and whether they may touch **this specific record**? Being logged in is not the same as being allowed.
- IDOR test in your head: if user A changes `/orders/123` to `/orders/124`, do they see user B's order? Look for queries that filter by an id from the request but never by the current user's id.
- Admin-only actions (delete user, refund, change price): verified on the server or in RLS, not only by hiding a button?

## 2. Supabase specifics
- Does any table holding personal data have RLS on **and** policies tied to `auth.uid()`?
- Are there `SECURITY DEFINER` functions or views that skip RLS? (Views run with the owner's rights by default.)
- Storage buckets: private for user files? Public only for truly public assets?
- Does the front end ever call `supabase.from(...)` with the service_role key?

## 3. Payments
- Is the price or plan read from the request body (user can change it) or from the server's own catalog?
- Does access to paid features depend on a server-verified payment state, not a flag the browser sets?
- Webhook handler verifies the signature and is idempotent (same event twice does not double-grant).

## 4. Auth flow
- Password reset, magic links and invites: do tokens expire and work once?
- Is there any "temporary" bypass, test user, or `if (email === "...")` shortcut left in code?
- Are sessions/JWTs checked on the server, or does the server trust a user id sent by the client?

## 5. Input and output
- File uploads: type and size limits, stored outside the web root or in a private bucket.
- User text rendered into HTML, emails or AI prompts: is it escaped or kept separate from instructions? (Prompt injection matters if an AI feature can read private data or call tools.)

## 6. Config and exposure
- Error messages and logs: do they leak stack traces, keys or user data?
- Rate limiting on login, signup, password reset and any endpoint that costs money (AI calls, SMS, email).
- Dependencies: `npm audit` / `pip-audit` if available, mention results only if actually run.

## What to say about things you did not check
List them in the report ("not covered: live Supabase dashboard settings, third-party services, hosting config"). Honest gaps build more trust than a clean-looking report.
