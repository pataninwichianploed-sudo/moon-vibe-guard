# moon-vibe-guard report

Files scanned: 7  
Critical: 4 | High: 9 | Medium: 2 | Low: 0

> Heuristic static scan. Verify each finding in the code. No findings does not mean the app is secure.

## 1. [CRITICAL] Stripe live secret key in code
- Where: `.env:2` (sk_l…(32 chars))
- Why it matters: A live Stripe secret key lets someone create charges, refunds and read customer data.
- Fix prompt:

```
Remove the Stripe secret key from the code and keep it only in a server-side environment variable. Roll the key in the Stripe dashboard right away.
```

## 2. [CRITICAL] Stripe live secret key in code
- Where: `api/stripe-webhook.js:1` (sk_l…(32 chars))
- Why it matters: A live Stripe secret key lets someone create charges, refunds and read customer data.
- Fix prompt:

```
Remove the Stripe secret key from the code and keep it only in a server-side environment variable. Roll the key in the Stripe dashboard right away.
```

## 3. [CRITICAL] AWS access key in code
- Where: `config.js:1` (AKIA…(20 chars))
- Why it matters: Anyone who can read this code (or the browser bundle) can use this key to run up bills or read your cloud data.
- Fix prompt:

```
Remove the AWS access key from the code and load it from a server-side environment variable. Then rotate the key in AWS (deleting it from code is not enough because it may already be copied).
```

## 4. [CRITICAL] Supabase service_role key in code
- Where: `src/lib/supabase.js:4` (eyJh…(131 chars))
- Why it matters: The service_role key bypasses all database security rules. Anyone holding it can read, change or delete every row.
- Fix prompt:

```
Remove the Supabase service_role key from the code. Use it only inside server-side functions (Edge Functions) via environment variables, and rotate the key in Supabase (Project Settings > API).
```

## 5. [HIGH] .env file present but not ignored by git
- Where: `.env:1`
- Why it matters: Environment files hold secrets. If they are not in .gitignore they get uploaded to GitHub with the rest of the project.
- Fix prompt:

```
Add .env and .env.* (except .env.example) to .gitignore, remove any committed .env from git history, and rotate every secret that was inside it.
```

## 6. [HIGH] Stripe webhook without signature verification
- Where: `api/stripe-webhook.js:1`
- Why it matters: Without verifying the Stripe signature, anyone can send a fake 'payment succeeded' request and get paid features for free.
- Fix prompt:

```
In the Stripe webhook handler, verify the request with stripe.webhooks.constructEvent using the raw body, the Stripe-Signature header and the webhook secret before doing anything else.
```

## 7. [HIGH] SQL built by joining text with user values
- Where: `server/db.js:2` (return db.query(`SELECT * FROM users WHERE name = '${name}'`))
- Why it matters: Building SQL with string concatenation lets attackers inject their own SQL commands and read or delete data.
- Fix prompt:

```
Rewrite this query to use parameterized queries (placeholders like $1 or ?) or the database library's query builder instead of inserting values into the SQL string.
```

## 8. [HIGH] Admin/role decision stored in browser storage
- Where: `src/components/Admin.jsx:2` (loca…(31 chars))
- Why it matters: localStorage can be edited by any visitor in seconds, so an 'is admin' flag read from it is not real protection.
- Fix prompt:

```
Do not trust localStorage for roles. Check the user's role on the server (or with RLS policies) for every admin action, and hide admin UI only as a convenience.
```

## 9. [HIGH] Secret-looking variable exposed to the browser
- Where: `src/lib/supabase.js:3` (VITE_SUPABASE_SERVICE_ROLE_KEY)
- Why it matters: Variables starting with VITE_, NEXT_PUBLIC_, REACT_APP_ or EXPO_PUBLIC_ are bundled into the public website, so everyone can read them.
- Fix prompt:

```
Rename this secret so it has no public prefix, move the code that uses it into a server-side function, and rotate the value because it was already public.
```

## 10. [HIGH] service_role referenced in front-end code
- Where: `src/lib/supabase.js:3` (const admin = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY)
- Why it matters: Front-end code runs in the visitor's browser. If the service_role key is used here, it is exposed. (Verify: it may only be a comment or server file.)
- Fix prompt:

```
Make sure the Supabase service_role key is never used in front-end code. Move any operation that needs it into a server-side Edge Function and call that function from the front end.
```

## 11. [HIGH] Database table without Row Level Security
- Where: `supabase/migrations/001_init.sql:1` (profiles)
- Why it matters: Supabase exposes tables through a public API. Without RLS, anyone with the public anon key can read or change every row in this table.
- Fix prompt:

```
Enable Row Level Security on this table and add policies so users can only read and change their own rows (for example using auth.uid() = user_id). Show me the SQL before applying it.
```

## 12. [HIGH] RLS policy allows everyone to change data
- Where: `supabase/migrations/001_init.sql:4` (orders: all)
- Why it matters: A policy using (true) on update, delete or all means RLS is on but does nothing: anyone allowed by the role can change any row.
- Fix prompt:

```
Replace this policy with one that checks ownership, for example USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id). Show me the SQL before applying it.
```

## 13. [HIGH] Broad database permissions granted to anonymous users
- Where: `supabase/migrations/001_init.sql:8` (grant all on public.profiles to anon)
- Why it matters: Granting write permissions to the anon role lets anyone on the internet write to the table if RLS is not blocking it.
- Fix prompt:

```
Remove the GRANT of insert/update/delete/all to anon and rely on RLS policies for authenticated users only.
```

## 14. [MEDIUM] Hardcoded password in code
- Where: `server/db.js:4` (hunt…(14 chars))
- Why it matters: Passwords written in code are visible to everyone with repository access.
- Fix prompt:

```
Move this password to a server-side environment variable and change the password, since it is already in your code history.
```

## 15. [MEDIUM] Raw HTML injected into the page
- Where: `src/components/Admin.jsx:4` (dang…(23 chars))
- Why it matters: Inserting unsanitized HTML lets attackers run their own scripts in other users' browsers (XSS).
- Fix prompt:

```
Stop using dangerouslySetInnerHTML/innerHTML with user-provided content. Render it as plain text, or sanitize it with a library such as DOMPurify first.
```
