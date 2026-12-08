# JWT Pentest Checklist — jwtscan coverage

Legend: ✅ automated · 🟡 semi-automated (tool generates artifact, you verify) · 🔲 manual

## A. Structure & passive analysis
- ✅ A1 Valid 3-segment structure, b64 JSON decode — Decode panel
- ✅ A2 `alg` identified; attack surface differs HS*/RS*/ES*/none — Findings
- ✅ A3 `exp` presence/expiry/lifetime; `iat`/`nbf` future anomaly — Findings
- ✅ A4 `kid`, `jku`, `x5u`, `jwk`, `x5c` header params flagged — Findings
- ✅ A5 PII/sensitive data in payload (email, name, phone, ssn) — Findings
- ✅ A6 Empty signature segment — Findings
- ✅ A7 Missing `iss`/`aud`/`jti` (weak binding, no replay detection) — Findings
- ✅ A8 Oversized token warning — Findings
- 🔲 A9 Compare two users' tokens: same `iss`/`aud`/key? Sequential `jti`/`sub` (predictable IDs)?

## B. Signature verification bypass
- ✅ B1 `alg=none` + case permutations (none/None/NONE/nOnE) — 4 variants
- ✅ B2 Empty signature — variant
- ✅ B3 Garbage/stripped signature — variant
- ✅ B4 Payload tamper keeping original sig (no-verify) — variant
- ✅ B5 RS256→HS256 confusion w/ pubkey PEM **and DER** — variant (needs PEM input)
- ✅ B6 ES256 psychic signature r=0,s=0 (CVE-2022-21449) — auto for ES* tokens
- ✅ B7 `jwk` header embed w/ attacker's own RSA key (CVE-2018-0114) — auto for RS* tokens
- ✅ B10 RSA pubkey recovery from 2+ signatures (gcd(s^e−em)) — Recover panel; auto-feeds B5
- 🔲 B8 RS→PS / ES→RS cross-asymmetric downgrade — rare; manual variant via Forge
- 🔲 B9 Truncated signature / signature-part fuzzing — manual

## C. Weak HMAC secret
- ✅ C1 HS256/384/512 wordlist crack — Crack panel
- ✅ C2 Built-in common-secret list (~60) — automatic
- ✅ C3 Token-derived candidates (iss/aud/kid/sub/appname splits + mutations: years, 123, !, _secret, _key…) — auto-prepended
- ✅ C4 User wordlist + auto-mutations — Crack panel
- ✅ C5 Empty secret "" — tried via kid traversal variants
- 🔲 C6 Large-scale crack (hashcat -m 16500 + rockyou) — export token manually
- 🔲 C7 Secret reuse hunt: same secret across envs/services (crack staging token → sign prod)

## D. Claims & authorization
- ✅ D1 Privilege claim flip (role/admin/scope→admin) unsigned — variant
- ✅ D2 Forgery with cracked/found secret — Forge panel
- ✅ D3 IDOR claim rotation (sub/uid/id → 1, 0, +1, −1, admin) — variants, signed if secret known
- ✅ D4 `aud` removal/wildcard/foreign-service — variants
- ✅ D5 `iss` removal/foreign — variants
- 🔲 D6 Second-account live verification (does victim see mutated state?) — use two tokens + Attack
- 🔲 D7 `jti` prediction/replay across users

## E. Time claims
- ✅ E1 Expired token acceptance (exp −1h, orig sig) — variant
- ✅ E2 `exp` removed — variant
- ✅ E3 `iat` far-future — variant
- ✅ E4 `nbf` future — variant
- ✅ E5 `exp` far-future / 0 / negative / >2³¹ overflow / string-typed — variants
- 🔲 E6 Clock-skew window probing (±minutes around exp) — manual with Forge

## F. Header injection
- ✅ F1 `kid` path traversal → /dev/null + empty/well-known secret — variants
- ✅ F2 `kid` SQLi — variant
- ✅ F3 `kid` command injection (`;sleep`, `|sleep$IFS`, backtick, %00) — variants, watch time_ms
- ✅ F4 `jku` → your URL (callback = fetch primitive; host your own JWKS to sign) — variant
- ✅ F5 `x5u` → your URL — variant
- 🔲 F6 `kid` → file with predictable content (robots.txt/css) → sign with file contents — manual
- 🔲 F7 jku/x5u allowlist bypass (.., @, redirects, DNS) — manual, iterate URLs

## G. Parser differentials / parameter pollution
- ✅ G1 Duplicate payload keys (first-vs-last wins) — variant
- ✅ G2 Duplicate `alg` header key (HS256→none / none→HS256) — 2 variants
- ✅ G3 Type confusion: claim as array/bool/int/object/null — 5 variants
- 🔲 G4 Unicode/homoglyph claim values, BOM tricks — manual via Forge
- 🔲 G5 Duplicate `Authorization` headers / header+query both present — manual via extra-headers + query placement

## H. Transport & lifecycle
- ✅ H1 Token placement: Authorization header / cookie / query param — Attack placement selector
- ✅ H2 Post-logout revocation — set Logout URL; flags token valid after logout
- ✅ H3 Replay detection (same token twice) — replay checkbox
- 🔲 H4 Password-change revocation — change password on acct, re-run Attack
- 🔲 H5 Concurrent-session policy, refresh-token rotation/reuse — manual
- 🔲 H6 Token leakage: in URL/referer/logs (browser history, proxies) — recon, manual
- 🔲 H7 localStorage vs httpOnly cookie (XSS token theft risk) — client-side review

## I. Supply/context
- ✅ I1 JWKS fetch → auto-load PEM for confusion — Fetch JWKS button
- 🔲 I2 Keys in JS bundle/GitHub/mobile APK — recon
- 🔲 I3 Staging↔prod key reuse, default framework secrets (e.g. Rails secret_key_base, Django SECRET_KEY-derived)
- 🔲 I4 Lib-specific CVEs by fingerprinting library (error messages, claim ordering) — manual

## Suggested order
1. Decode → read findings (2 min)
2. Crack — derived candidates run first, then wordlist+mutations
3. RS256? Fetch JWKS → PEM (or Recover pubkey from 2+ tokens if JWKS hidden) → variants (confusion + jwk-embed)
4. Generate variants → Run attack on a low-value GET endpoint
5. Any VULN → confirm manually 3×, capture req/resp
6. Secret found → Forge → signed IDOR/priv-esc tokens → second account verifies impact
