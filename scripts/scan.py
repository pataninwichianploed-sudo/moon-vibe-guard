#!/usr/bin/env python3
"""moon-vibe-guard scanner: zero-dependency static checks for apps built with AI tools.

Usage:
    python3 scan.py <project_dir> [--format json|md] [--out FILE] [--fail-on LEVEL]

This is a heuristic static scan. It finds common mistakes AI app builders and coding
assistants leave behind (leaked keys, missing Supabase RLS, client-side-only auth,
unsafe Stripe webhooks, injection patterns). Every finding must be verified by reading
the code. It is NOT a penetration test and cannot prove an app is secure.
"""
import argparse
import base64
import json
import re
import sys
from pathlib import Path

VERSION = "0.1.1"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", ".venv", "venv",
             "__pycache__", ".turbo", "coverage", ".cache", "vendor", ".svelte-kit"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
              "composer.lock", "poetry.lock", "Cargo.lock"}
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
            ".py", ".php", ".rb", ".go", ".html"}
SCAN_EXT = CODE_EXT | {".json", ".sql", ".yml", ".yaml", ".toml", ".sh", ".txt"}
MAX_BYTES = 1_000_000
SERVER_HINTS = {"api", "functions", "server", "supabase", "scripts", "backend",
                "migrations", "edge-functions", "netlify", "lambda"}
TEST_DIRS = {"test", "tests", "__tests__", "e2e", "spec", "specs", "cypress", "playwright",
             "fixtures", "__mocks__", "mocks"}
VERIFY_MARKS = ("constructevent", "construct_event", "verifyheader", "verify_header",
                "verifywebhook", "verify_webhook", "verifysignature", "verify_signature",
                "timingsafeequal")
WEBHOOK_HANDLER_MARKS = ("stripe-signature", "checkout.session", "payment_intent.",
                         "invoice.paid", "event.type")
PUBLIC_ENV_NAME = re.compile(r"(?i)^(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC)_|PUBLISHABLE|ANON"
                             r"|_URL$|PROJECT_ID|SITE_|CLIENT_TOKEN|CLIENT_ID$")

CHECKS = {
    "secret-aws": ("critical", "AWS access key in code",
        "Anyone who can read this code (or the browser bundle) can use this key to run up bills or read your cloud data.",
        "Remove the AWS access key from the code and load it from a server-side environment variable. Then rotate the key in AWS (deleting it from code is not enough because it may already be copied)."),
    "secret-stripe-live": ("critical", "Stripe live secret key in code",
        "A live Stripe secret key lets someone create charges, refunds and read customer data.",
        "Remove the Stripe secret key from the code and keep it only in a server-side environment variable. Roll the key in the Stripe dashboard right away."),
    "secret-openai": ("critical", "AI provider API key in code",
        "Exposed AI keys get scraped within hours and used to run up your bill.",
        "Remove the API key from the code, call the AI provider only from a server-side function, and rotate the key in the provider dashboard."),
    "secret-github": ("critical", "GitHub token in code",
        "A GitHub token can give access to your repositories.",
        "Remove the GitHub token from the code and revoke it in GitHub settings, then create a new one stored only as a server-side secret."),
    "secret-slack": ("high", "Slack token in code",
        "A Slack token can read or post messages in your workspace.",
        "Remove the Slack token from the code, store it as a server-side secret, and revoke the old token in Slack."),
    "secret-google": ("medium", "Google API key in code",
        "Some Google keys (like Maps) are meant to be public, but only if restricted by domain/API. Unrestricted keys can be abused.",
        "Check this Google API key in Google Cloud Console and restrict it to your website domain and only the APIs you use. If it is not meant to be public, move it to a server-side secret and rotate it."),
    "secret-private-key": ("critical", "Private key committed to code",
        "A private key in the repository lets others impersonate your server or decrypt data.",
        "Remove the private key file from the project, add it to .gitignore, generate a new key pair, and replace the old one everywhere it was used."),
    "supabase-service-role-jwt": ("critical", "Supabase service_role key in code",
        "The service_role key bypasses all database security rules. Anyone holding it can read, change or delete every row.",
        "Remove the Supabase service_role key from the code. Use it only inside server-side functions (Edge Functions) via environment variables, and rotate the key in Supabase (Project Settings > API)."),
    "client-env-secret": ("high", "Secret-looking variable exposed to the browser",
        "Variables starting with VITE_, NEXT_PUBLIC_, REACT_APP_ or EXPO_PUBLIC_ are bundled into the public website, so everyone can read them.",
        "Rename this secret so it has no public prefix, move the code that uses it into a server-side function, and rotate the value because it was already public."),
    "service-role-in-client": ("high", "service_role referenced in front-end code",
        "Front-end code runs in the visitor's browser. If the service_role key is used here, it is exposed. (Verify: it may only be a comment or server file.)",
        "Make sure the Supabase service_role key is never used in front-end code. Move any operation that needs it into a server-side Edge Function and call that function from the front end."),
    "env-not-ignored": ("high", ".env file present but not ignored by git",
        "Environment files hold secrets. If they are not in .gitignore they get uploaded to GitHub with the rest of the project. (Severity is low when the file holds only public-looking values.)",
        "Add .env and .env.* (except .env.example) to .gitignore, remove any committed .env from git history, and rotate every secret that was inside it."),
    "rls-missing": ("high", "Database table without Row Level Security",
        "Supabase exposes tables through a public API. Without RLS, anyone with the public anon key can read or change every row in this table.",
        "Enable Row Level Security on this table and add policies so users can only read and change their own rows (for example using auth.uid() = user_id). Show me the SQL before applying it."),
    "rls-disabled": ("high", "Row Level Security explicitly disabled",
        "RLS was switched off on a table, which makes all its rows public through the API.",
        "Re-enable Row Level Security on this table and add owner-only policies. Show me the SQL before applying it."),
    "rls-policy-open-write": ("high", "RLS policy allows everyone to change data",
        "A policy using (true) on update, delete or all means RLS is on but does nothing: anyone in the allowed role can change any row. Check whether the role is really limited to trusted users.",
        "Replace this policy with one that checks ownership or an admin role, for example USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id). Show me the SQL before applying it."),
    "rls-policy-open-read": ("medium", "RLS policies let everyone read all rows",
        "A select policy using (true) makes every row readable by that role. Fine for public content or data every logged-in user may see, dangerous for personal data.",
        "Check each table listed. If it holds personal or private data, restrict the select policy to the row owner. If it is meant to be shared, keep it and note that in a comment."),
    "rls-grant-anon": ("high", "Write permissions granted to anonymous users on a table without RLS",
        "Granting write permissions to the anon role on a table with no RLS lets anyone on the internet change it.",
        "Enable RLS on these tables and remove the GRANT of insert/update/delete/all to anon, relying on policies for authenticated users only."),
    "client-side-auth": ("high", "Admin/role decision stored in browser storage",
        "localStorage can be edited by any visitor in seconds, so an 'is admin' flag read from it is not real protection.",
        "Do not trust localStorage for roles. Check the user's role on the server (or with RLS policies) for every admin action, and hide admin UI only as a convenience."),
    "stripe-webhook-unverified": ("high", "Stripe webhook without signature verification",
        "Without verifying the Stripe signature, anyone can send a fake 'payment succeeded' request and get paid features for free.",
        "In the Stripe webhook handler, verify the request with stripe.webhooks.constructEvent using the raw body, the Stripe-Signature header and the webhook secret before doing anything else."),
    "sql-injection": ("high", "SQL built by joining text with user values",
        "Building SQL with string concatenation lets attackers inject their own SQL commands and read or delete data.",
        "Rewrite this query to use parameterized queries (placeholders like $1 or ?) or the database library's query builder instead of inserting values into the SQL string."),
    "xss-dangerous-html": ("medium", "Raw HTML injected into the page",
        "Inserting unsanitized HTML lets attackers run their own scripts in other users' browsers (XSS).",
        "Stop using dangerouslySetInnerHTML/innerHTML with user-provided content. Render it as plain text, or sanitize it with a library such as DOMPurify first."),
    "eval-usage": ("medium", "eval() or new Function() used",
        "Running text as code is a common path for code injection.",
        "Remove eval()/new Function() and replace it with safe parsing (for example JSON.parse) or explicit logic."),
    "cors-wildcard": ("medium", "CORS allows every website",
        "Access-Control-Allow-Origin set to * lets any website call your API from a visitor's browser. Risky if the API uses cookies or private data.",
        "Restrict CORS to your own domain(s) instead of *."),
    "hardcoded-password": ("medium", "Hardcoded password in code",
        "Passwords written in code are visible to everyone with repository access.",
        "Move this password to a server-side environment variable and change the password, since it is already in your code history."),
    "tls-verify-off": ("medium", "TLS certificate verification turned off",
        "Disabling certificate checks makes connections easy to intercept.",
        "Remove the setting that disables certificate verification and fix the underlying certificate problem instead."),
}

# (check id, compiled regex, allowed extensions or None for all). None = secret rule, runs on test files too.
LINE_RULES = [
    ("secret-aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), None),
    ("secret-stripe-live", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"), None),
    ("secret-openai", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}\b"), None),
    ("secret-github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), None),
    ("secret-slack", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), None),
    ("secret-google", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), None),
    ("xss-dangerous-html", re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=(?!=)"), CODE_EXT),
    ("eval-usage", re.compile(r"(?<![\w.])eval\s*\(|new\s+Function\s*\("), CODE_EXT),
    ("cors-wildcard", re.compile(r"""(?i)(?:Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|origin\s*:\s*["']\*["'])"""), CODE_EXT),
    ("client-side-auth", re.compile(r"""localStorage\.getItem\(\s*["'](?:is_?admin|isAdmin|role|user_?role)["']\s*\)"""), CODE_EXT),
    ("tls-verify-off", re.compile(r"rejectUnauthorized\s*:\s*false|verify\s*=\s*False"), CODE_EXT),
]
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
CLIENT_ENV = re.compile(r"\b(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*"
                        r"(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|STRIPE_SK)[A-Z0-9_]*")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
SQL_WORDS = re.compile(r"(?i)\b(?:select|insert\s+into|update|delete\s+from)\b[^;\n]{0,200}"
                       r"(?:\$\{[^}]+\}|[\"'`]\s*\+\s*\w+|[\"']\s*%\s*[\(\w]|\bf[\"'])")
PASSWORD_RE = re.compile(r"""(?i)\b\w*(?:password|passwd|admin_pass)\w*\s*[=:]\s*["']([^"']{4,})["']""")
PLACEHOLDERS = ("your", "example", "changeme", "xxxx", "<", "placeholder", "password", "test", "dummy", "...")


def mask(value):
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…({len(value)} chars)"


def redact(line):
    """Return a code line with anything that looks like a secret masked, safe to put in a report."""
    line = JWT_RE.sub(lambda m: mask(m.group(0)), line)
    for cid, rx, _ in LINE_RULES:
        if cid.startswith("secret-"):
            line = rx.sub(lambda m: mask(m.group(0)), line)
    line = re.sub(r"""(?i)(\w*(?:password|passwd)\w*\s*[=:]\s*)(["'])[^"']+\2""", r"\1\2***\2", line)
    return line.strip()[:120]


def jwt_claims(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def jwt_role(token):
    return jwt_claims(token).get("role")


def is_env_file(path):
    n = path.name.lower()
    return n.startswith(".env") and not n.endswith((".example", ".sample", ".template"))


def is_test_path(rel_parts):
    if any(part.lower() in TEST_DIRS for part in rel_parts[:-1]):
        return True
    n = rel_parts[-1].lower()
    return bool(re.search(r"\.(?:test|spec)\.[jt]sx?$|_test\.py$|^test_", n))


def env_has_secretish(text):
    """True if a .env file holds any variable that is not obviously public by design."""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        name, value = s.split("=", 1)
        if value.strip().strip("\"'") and not PUBLIC_ENV_NAME.search(name.strip()):
            return True
    return False


def iter_files(root):
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        n = p.name
        if n in SKIP_FILES or n.endswith((".min.js", ".map")):
            continue
        if p.suffix.lower() in SCAN_EXT or n.lower().startswith(".env"):
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p


def read(p):
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def env_ignored(root, env_path):
    for gi in {root / ".gitignore", env_path.parent / ".gitignore"}:
        if gi.exists():
            for line in read(gi).splitlines():
                s = line.strip().lstrip("/")
                if s and not s.startswith("#") and (s.startswith(".env") or s in ("*.env", "**/.env")):
                    return True
    return False


def scan(root):
    root = Path(root).resolve()
    findings, seen = [], set()
    files = list(iter_files(root))

    def add(cid, path, line, evidence="", sev=None):
        rel = str(path.relative_to(root))
        key = (cid, rel, line)
        if key in seen:
            return
        seen.add(key)
        base_sev, title, why, fix = CHECKS[cid]
        findings.append({"id": cid, "severity": sev or base_sev, "title": title, "file": rel, "line": line,
                         "evidence": evidence, "why": why, "fix_prompt": fix})

    created, rls_on = {}, set()
    open_reads, grants, views = {}, [], set()
    for p in files:
        text = read(p)
        ext = p.suffix.lower()
        rel_parts = p.relative_to(root).parts
        test = is_test_path(rel_parts)
        env = is_env_file(p)
        ignored = env and env_ignored(root, p)
        if env and not ignored:
            add("env-not-ignored", p, 1, "", None if env_has_secretish(text) else "low")
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            if len(line) > 5000:
                line = line[:5000]
            m = CLIENT_ENV.search(line)
            if m:
                add("client-env-secret", p, i, m.group(0))
            if ignored:
                continue  # secrets inside a git-ignored .env are the expected place
            for cid, rx, exts in LINE_RULES:
                if exts is not None and (ext not in exts or test):
                    continue
                m = rx.search(line)
                if not m:
                    continue
                if cid == "xss-dangerous-html" and p.name in ("chart.tsx", "chart.jsx") and "THEMES" in text:
                    continue  # shadcn/ui chart: injects developer-defined CSS, not user input
                add(cid, p, i, mask(m.group(0)) if cid.startswith("secret-") else "")
            pk = PRIVATE_KEY_RE.search(line)
            if pk and ".replace(" not in line and "/g" not in line:
                tail = (line[pk.end():] + (lines[i] if i < len(lines) else "")).replace("\\n", "")
                if re.search(r"[A-Za-z0-9+/]{40,}", tail):
                    add("secret-private-key", p, i, "")
            for m in JWT_RE.finditer(line):
                claims = jwt_claims(m.group(0))
                if claims.get("role") == "service_role" and claims.get("iss") != "supabase-demo":
                    # iss=supabase-demo is Supabase's public local-dev key, not a secret
                    example = p.name.lower().endswith((".example", ".sample", ".template"))
                    add("supabase-service-role-jwt", p, i, mask(m.group(0)), "medium" if example else None)
            if ext in CODE_EXT and not env and not test:
                low = line.lower()
                parts = {x.lower() for x in rel_parts[:-1]}
                if re.search(r"service_?role", low) and not (parts & SERVER_HINTS):
                    add("service-role-in-client", p, i, redact(line))
                if SQL_WORDS.search(line) and re.search(r"(?i)query|execute|raw|sql|cursor", line):
                    add("sql-injection", p, i, redact(line))
                pm = PASSWORD_RE.search(line)
                if (pm and not any(w in pm.group(1).lower() for w in PLACEHOLDERS) and " " not in pm.group(1)
                        and "error" not in low and "message" not in low):
                    add("hardcoded-password", p, i, mask(pm.group(1)))
        if ext in CODE_EXT and not test:
            low = "\n".join(l for l in text.lower().splitlines()
                            if not l.strip().startswith(("//", "*", "/*", "#")))
            if ("stripe" in low and ("webhook" in low or "webhook" in p.name.lower() or "webhook" in str(p.parent).lower()) and any(k in low for k in WEBHOOK_HANDLER_MARKS)
                    and not any(k in low for k in VERIFY_MARKS)):
                add("stripe-webhook-unverified", p, 1, "")
        if ext == ".sql" and not test:
            sql = re.sub(r"--[^\n]*", "", text)
            for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?", sql, re.I):
                if m.group(1) in (None, "public"):
                    created.setdefault(m.group(2).lower(), (p, sql.count("\n", 0, m.start()) + 1))
            for m in re.finditer(r"create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+(?:\"?public\"?\.)?\"?(\w+)\"?", sql, re.I):
                views.add(m.group(1).lower())
            for m in re.finditer(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?public\"?\.)?\"?(\w+)\"?\s+"
                                 r"enable\s+row\s+level\s+security", sql, re.I):
                rls_on.add(m.group(1).lower())
            for m in re.finditer(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?public\"?\.)?\"?(\w+)\"?\s+"
                                 r"disable\s+row\s+level\s+security", sql, re.I):
                add("rls-disabled", p, sql.count("\n", 0, m.start()) + 1, m.group(1))
            for m in re.finditer(r"create\s+policy\s+(\"[^\"]+\"|\w+)\s+on\s+(?:\"?public\"?\.)?\"?(\w+)\"?(.*?);",
                                 sql, re.I | re.S):
                body = m.group(3).lower()
                if re.search(r"(using|with\s+check)\s*\(\s*true\s*\)", body):
                    cmd = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", body)
                    cmd = cmd.group(1) if cmd else "all"
                    line_no = sql.count("\n", 0, m.start()) + 1
                    if cmd in ("all", "update", "delete"):
                        add("rls-policy-open-write", p, line_no, f"{m.group(2)}: {cmd}")
                    else:
                        open_reads.setdefault(p, []).append((line_no, m.group(2).lower()))
            for m in re.finditer(r"grant\s+([^;]*?)\s+on\s+(all\s+tables\s+in\s+schema\s+public|"
                                 r"(?:table\s+)?(?:\"?public\"?\.)?\"?(\w+)\"?)\s+to\s+([^;]*)", sql, re.I):
                privs, target, tbl, roles = m.group(1), m.group(2), m.group(3), m.group(4)
                if re.search(r"\b(all|insert|update|delete)\b", privs, re.I) and re.search(r"\banon\b", roles, re.I):
                    grants.append((p, sql.count("\n", 0, m.start()) + 1,
                                   None if target.lower().startswith("all") else tbl.lower()))

    for table, (p, line) in created.items():
        if table not in rls_on:
            add("rls-missing", p, line, table)
    for p, items in open_reads.items():
        tables = sorted({t for _, t in items})
        add("rls-policy-open-read", p, items[0][0],
            f"{len(items)} policies on: " + ", ".join(tables[:6]) + ("…" if len(tables) > 6 else ""))
    bare = {}
    for p, line, table in grants:
        if table is None:
            add("rls-grant-anon", p, line, "blanket grant on all tables; verify every table has RLS", "medium")
        elif table not in rls_on and table not in views:
            bare.setdefault(p, []).append((line, table))
    for p, items in bare.items():
        tables = sorted({t for _, t in items})
        add("rls-grant-anon", p, items[0][0], f"{len(tables)} tables without RLS: " + ", ".join(tables[:6]))

    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["file"], f["line"]))
    summary = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    return {"scanner": "moon-vibe-guard", "version": VERSION, "root": str(root),
            "files_scanned": len(files), "summary": summary, "findings": findings}


def to_markdown(result):
    s = result["summary"]
    out = ["# moon-vibe-guard report", "",
           f"Files scanned: {result['files_scanned']}  ",
           f"Critical: {s['critical']} | High: {s['high']} | Medium: {s['medium']} | Low: {s['low']}", "",
           "> Heuristic static scan. Verify each finding in the code. No findings does not mean the app is secure.", ""]
    if not result["findings"]:
        out.append("No issues found by these checks.")
    for n, f in enumerate(result["findings"], 1):
        out += [f"## {n}. [{f['severity'].upper()}] {f['title']}",
                f"- Where: `{f['file']}:{f['line']}`" + (f" ({f['evidence']})" if f["evidence"] else ""),
                f"- Why it matters: {f['why']}", "- Fix prompt:", "", "```", f["fix_prompt"], "```", ""]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--format", choices=["json", "md"], default="json")
    ap.add_argument("--out")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), help="exit 1 if a finding at this level or worse exists")
    a = ap.parse_args()
    if not Path(a.path).is_dir():
        sys.exit(f"error: {a.path} is not a directory")
    result = scan(a.path)
    text = json.dumps(result, indent=2, ensure_ascii=False) if a.format == "json" else to_markdown(result)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    else:
        print(text)
    if a.fail_on and any(SEV_ORDER[f["severity"]] <= SEV_ORDER[a.fail_on] for f in result["findings"]):
        sys.exit(1)


if __name__ == "__main__":
    main()
