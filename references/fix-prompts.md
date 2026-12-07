# Writing fix prompts for non-technical users

The user probably cannot judge code, but can paste text into Lovable, Base44, Bolt, Replit or Cursor. Each fix prompt should work on its own, without the report around it.

## Pattern
1. Name the file and the problem in one sentence.
2. State the end result wanted (not the implementation trivia).
3. Ask the builder to **show the change before applying it** for anything touching the database or payments.
4. Ask it to tell you what you must do yourself (for example rotate a key), because builders cannot do that.

## Examples

**Leaked key**
> In `src/lib/api.js` there is an API key written directly in the code. Move it to a server-side environment variable, make the front end call a server function instead, and list the secrets I need to rotate myself.

**Missing RLS**
> The table `orders` has no Row Level Security. Enable RLS and add policies so a signed-in user can only read and change rows where `user_id = auth.uid()`. Show me the SQL first, then apply it, then tell me how to test that user A cannot see user B's orders.

**Client-side admin check**
> The admin page decides who is an admin using `localStorage`. Move the check to the server: store the role in a protected table, verify it on every admin action, and make RLS block non-admins. Keep the UI hiding only as a convenience.

**Stripe webhook**
> The Stripe webhook in `api/stripe-webhook.js` does not verify signatures. Verify each request with the Stripe signing secret before processing, ignore events that fail, and make the handler safe to run twice for the same event.

## Tone for the report
- Lead with the consequence ("anyone could read every customer's email"), then the cause.
- Avoid jargon; if a term is unavoidable (RLS), explain it once in a sentence.
- Do not scare. State severity honestly and give the next step.
- If the user writes Thai, write Thai; keep file names, table names and code identifiers untranslated inside prompts, and offer the prompt in English too, since most AI builders work best with English instructions.
