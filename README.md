# jwtscan

Web-based JWT security testing toolkit for penetration testers and bug bounty hunters.
Local-only Flask GUI covering the full JWT attack surface — from passive analysis to
algorithm confusion, RSA public-key recovery, and live automated attacks against a target.

> **Authorized use only.** This tool is intended for security testing of systems you own
> or have explicit written permission to test.

![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/deps-flask%20%C2%B7%20gmpy2%20%C2%B7%20cryptography-green)

## Features

### Passive analysis
- Structure/decode with instant findings: missing `exp`/`iss`/`aud`/`jti`, PII in claims,
  privilege claims, `kid`/`jku`/`x5u`/`jwk` header injection surface, oversized tokens,
  clock anomalies

### HMAC secret cracking
- HS256/384/512 wordlist cracking with a built-in common-secret list
- **Context-derived candidates**: splits `iss`/`aud`/`kid`/`sub`/hostname into pieces and
  mutates them (`+123`, `+2026`, `_secret`, `_key`, `!`, case variants…) — runs before the
  wordlist because real-world secrets are usually the app name plus digits
- Custom wordlist support with automatic mutation

### RSA public key recovery (no JWKS needed)
- Recovers the RSA public modulus from **2+ RS256/384/512 tokens** signed with the same key
- Implements the gcd attack: `gcd(s₁ᵉ − em₁, s₂ᵉ − em₂, …)` over PKCS#1 v1.5 encoded messages
  using GMP-accelerated bignums (`gmpy2`) — ~20s for 2048-bit keys
- Self-verifies the recovered key against every token's signature, exports PEM
- This is the missing link for RS→HS confusion when `/.well-known/jwks.json` is hidden

### ~39 attack variants per token, auto-generated
| Category | Techniques |
|---|---|
| alg=none | 4 case permutations (`none`/`None`/`NONE`/`nOnE`) |
| signature verification | empty sig, garbage sig, unsigned payload tamper |
| algorithm confusion | RS256→HS256 with PEM **and DER** key forms (auto-fed from JWKS fetch or key recovery) |
| CVE exploitation | **jwk-embed** (CVE-2018-0114 — real RSA keypair generated, token self-signed) · **ES256 psychic signature** r=0,s=0 (CVE-2022-21449) |
| time claims | no-exp, `iat`/`nbf` future, exp far-future/0/negative/overflow/string-typed |
| IDOR | `sub`/`uid`/`id` rotation (→ 1, 0, ±1, admin) |
| aud/iss | removal, wildcard, foreign values — token-confusion testing |
| parameter pollution | duplicate JSON payload keys (first-vs-last parser differential), duplicate `alg` header keys, type confusion (array/bool/int/object/null) |
| header injection | `kid` traversal (/dev/null), SQLi, command injection (`;sleep`, backticks, `$IFS`, null byte) · `jku`/`x5u` callback injection |

Variants touching claims are **signed properly** when a cracked/known secret is supplied,
otherwise they carry the original signature (testing whether the server verifies at all).

### Live attack mode
- Fires baseline + all variants at your target endpoint
- Token placement: `Authorization` header (custom scheme) / cookie / query param
- Verdict engine: only flags `VULN` when an **invalid** token is accepted —
  correctly-signed mutations are reported as `accepted (validly signed) — review claim semantics`
- **Revocation check**: hits your logout endpoint then reuses the token
- **Replay detection**: sends the same token twice
- Expandable response bodies, timing (watch `kid` command injection sleep)

### Misc
- JWKS fetcher: grabs RSA pubkey from a JWKS URL straight into the confusion field
- Forge panel: sign arbitrary header/payload with any secret
- Copy-all-variants (one per line — Burp Intruder / ffuf / shell-loop friendly)
- `jwtcore.py` is dependency-light and usable standalone as a Python library

## Install & run

```bash
git clone https://github.com/FarhadEbrahimi/jwtscan.git
cd jwtscan
pip3 install -r requirements.txt
python3 app.py
# open http://127.0.0.1:5150
```

`gmpy2` is required for RSA key recovery; everything else works without it.
Binds to `127.0.0.1` only — the tool never exposes itself on the network.

## Typical workflow

1. Paste a captured token — read the findings
2. **Crack** — derived candidates first, then wordlist
3. RS256 target? **Fetch JWKS**, or paste 2+ tokens into **Recover** if JWKS is hidden
4. **Generate Attack Variants** → **Run attack** against an authenticated endpoint
5. Any `VULN` → reproduce manually 3× before reporting
6. Secret cracked? → Forge signed IDOR/priv-esc tokens; verify with a second account

See [CHECKLIST.md](CHECKLIST.md) for the full pentest checklist mapped to tool coverage
(~75% automated) and what remains manual.

## Project layout

```
jwtscan/
├── app.py            # Flask API + server (port 5150)
├── jwtcore.py        # all attack logic — pure Python, importable standalone
├── templates/        # single-page GUI
├── static/           # css + js
├── CHECKLIST.md      # comprehensive JWT pentest checklist w/ automation coverage
└── requirements.txt
```

## Roadmap

- Docker image
- CLI mode for headless automation
- Postman/Burp import of captured traffic

## Legal

For authorized security testing and research only. You are responsible for ensuring you
have permission to test any target you point this at.
