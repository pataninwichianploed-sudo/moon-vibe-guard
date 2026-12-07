#!/usr/bin/env python3
"""Builds fake fixture apps in a temp dir and checks the scanner against expected results.
All secrets below are FAKE test values generated for this test."""
import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCAN = Path(__file__).resolve().parent.parent / "scripts" / "scan.py"


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def fake_jwt(role):
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'iss': 'supabase', 'role': role})}.FAKESIGNATUREFAKESIGNATURE12345"


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    # fake key prefixes are assembled at runtime so no secret-shaped literal sits in this file
    text = text.replace("@@SK@@", "sk_" + "live_").replace("@@AKIA@@", "AKIA")
    p.write_text(text, encoding="utf-8")


def build_vulnerable(root):
    w(root, "src/lib/supabase.js", f"""import {{ createClient }} from '@supabase/supabase-js'
const url = import.meta.env.VITE_SUPABASE_URL
const admin = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY
const KEY = "{fake_jwt('service_role')}"
export const supabase = createClient(url, KEY)
""")
    w(root, "src/components/Admin.jsx", """export default function Admin() {
  const isAdmin = localStorage.getItem('isAdmin')
  const bio = window.currentBio
  return isAdmin ? <div dangerouslySetInnerHTML={{__html: bio}} /> : null
}
""")
    w(root, "api/stripe-webhook.js", """const stripe = require('stripe')('@@SK@@FAKEFAKEFAKEFAKEFAKE1234')
export default async function handler(req, res) {
  // stripe webhook
  const event = req.body
  if (event.type === 'checkout.session.completed') { await grantAccess(event.data.object.customer) }
  res.json({ ok: true })
}
""")
    w(root, "server/db.js", """async function findUser(name) {
  return db.query(`SELECT * FROM users WHERE name = '${name}'`)
}
const dbPassword = "hunter2hunter2"
module.exports = { findUser }
""")
    w(root, "config.js", "export const awsKey = '@@AKIA@@ABCDEFGHIJKLMNOP'\n")
    w(root, "supabase/migrations/001_init.sql", """create table public.profiles (id uuid primary key, email text);
create table public.orders (id uuid primary key, user_id uuid, total int);
alter table public.orders enable row level security;
create policy "all access" on public.orders for all using (true);
create table public.notes (id uuid primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
grant all on public.profiles to anon;
""")
    w(root, ".env", "VITE_SUPABASE_URL=https://x.supabase.co\nSTRIPE_KEY=@@SK@@FAKEFAKEFAKEFAKEFAKE9999\n")


def build_clean(root):
    w(root, ".gitignore", "node_modules\n.env\n.env.*\n!.env.example\n")
    w(root, ".env", "STRIPE_SECRET=@@SK@@FAKEFAKEFAKEFAKEFAKE0000\nSUPABASE_SERVICE_ROLE_KEY=" + fake_jwt("service_role") + "\n")
    w(root, ".env.example", "STRIPE_SECRET=\nSUPABASE_SERVICE_ROLE_KEY=\n")
    w(root, "src/lib/supabase.js", f"""import {{ createClient }} from '@supabase/supabase-js'
export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, "{fake_jwt('anon')}")
""")
    w(root, "src/App.jsx", "export default function App() { return <h1>Hello</h1> }\n")
    # regression fixtures: real-world false positives seen on public Lovable/Bolt repos (v0.1.1)
    w(root, "src/components/ui/chart.tsx", "const THEMES = {light:''}\nexport const C = () => <style dangerouslySetInnerHTML={{__html: THEMES.light}} />\n")
    w(root, "e2e/auth.spec.ts", "const key = process.env.SUPABASE_SERVICE_ROLE_KEY\n")
    w(root, ".env", "VITE_SUPABASE_URL=https://x.supabase.co\nVITE_SUPABASE_PUBLISHABLE_KEY=abc\n")
    w(root, "supabase/migrations/002_views.sql", "create table public.docs (id int);\nalter table public.docs enable row level security;\ncreate view public.docs_public as select id from public.docs;\ngrant all on public.docs to anon;\ngrant all on public.docs_public to anon;\n")
    w(root, "src/lib/tickets.server.ts", "// the verified webhook moves a registration to paid\nexport const x = 1\n")
    w(root, "src/lib/validate.ts", "const msg = 'password: must be at least 8 characters'\nconst s = pem.replace('-----BEGIN PRIVATE KEY-----', '')\n")
    w(root, "supabase/functions/stripe-webhook/index.ts", """import Stripe from 'stripe'
const stripe = new Stripe(Deno.env.get('STRIPE_SECRET')!)
Deno.serve(async (req) => {
  const body = await req.text()
  const event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, Deno.env.get('WEBHOOK_SECRET')!)
  return new Response('ok')
})
""")
    w(root, "server/db.js", "async function findUser(name) { return db.query('SELECT * FROM users WHERE name = $1', [name]) }\n")
    w(root, "supabase/migrations/001_init.sql", """create table public.notes (id uuid primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
""")


def run(path):
    out = subprocess.run([sys.executable, str(SCAN), str(path)], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def main():
    failures = []
    with tempfile.TemporaryDirectory() as td:
        vul, clean = Path(td) / "vulnerable", Path(td) / "clean"
        build_vulnerable(vul)
        build_clean(clean)
        rv, rc = run(vul), run(clean)

    ids_v = {(f["id"], f["file"]) for f in rv["findings"]}
    expected = [
        ("supabase-service-role-jwt", "src/lib/supabase.js"),
        ("client-env-secret", "src/lib/supabase.js"),
        ("service-role-in-client", "src/lib/supabase.js"),
        ("client-side-auth", "src/components/Admin.jsx"),
        ("xss-dangerous-html", "src/components/Admin.jsx"),
        ("secret-stripe-live", "api/stripe-webhook.js"),
        ("stripe-webhook-unverified", "api/stripe-webhook.js"),
        ("sql-injection", "server/db.js"),
        ("hardcoded-password", "server/db.js"),
        ("secret-aws", "config.js"),
        ("rls-missing", "supabase/migrations/001_init.sql"),
        ("rls-policy-open-write", "supabase/migrations/001_init.sql"),
        ("rls-grant-anon", "supabase/migrations/001_init.sql"),
        ("env-not-ignored", ".env"),
        ("secret-stripe-live", ".env"),
    ]
    for e in expected:
        if e not in ids_v:
            failures.append(f"MISSED expected finding {e}")

    rls_missing = [f["evidence"] for f in rv["findings"] if f["id"] == "rls-missing"]
    if rls_missing != ["profiles"]:
        failures.append(f"rls-missing should flag only 'profiles', got {rls_missing}")
    blob = json.dumps(rv)
    for leak in ("FAKESIGNATURE", "FAKEFAKEFAKEFAKEFAKE", "hunter2hunter2", "AKIA" + "ABCDEFGHIJKLMNOP"):
        if leak in blob:
            failures.append(f"secret value leaked into report output: {leak}")
    if any("FAKEFAKEFAKEFAKEFAKE" in f["evidence"] for f in rv["findings"]):
        failures.append("full secret leaked into evidence")
    # a committed .env with only public values is allowed to produce one LOW note, nothing else
    bad = [f for f in rc["findings"] if not (f["id"] == "env-not-ignored" and f["severity"] == "low")]
    if bad:
        failures.append("FALSE POSITIVES on clean app: " + json.dumps([(f["id"], f["file"], f["line"]) for f in bad]))

    print(f"vulnerable app: {len(rv['findings'])} findings {rv['summary']}")
    print(f"clean app:      {len(rc['findings'])} findings")
    print(f"expected findings checked: {len(expected)}")
    if failures:
        print("\nFAILED:")
        for f in failures:
            print(" -", f)
        sys.exit(1)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
