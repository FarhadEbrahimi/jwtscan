"""jwtscan — web GUI for JWT security testing. Local use only (127.0.0.1)."""

import json
import time

import requests
from flask import Flask, jsonify, render_template, request

import jwtcore

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


@app.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/decode", methods=["POST"])
def api_decode():
    token = request.json.get("token", "")
    t = jwtcore.parse(token)
    return jsonify({**t, "findings": jwtcore.analyze(token)})


@app.route("/api/crack", methods=["POST"])
def api_crack():
    d = request.json
    token = d.get("token", "")
    words = list(jwtcore.COMMON_SECRETS)
    derived = jwtcore.derive_secret_candidates(token, d.get("hostname", ""))
    words = derived + words  # context-derived guesses first — cheap and high hit rate
    extra = d.get("words")
    if extra:
        if isinstance(extra, str):
            extra = extra.splitlines()
        words = jwtcore.mutate_words(extra) + words
    return jsonify({**jwtcore.crack(token, words), "derived_count": len(derived)})


@app.route("/api/fetch_jwks", methods=["POST"])
def api_fetch_jwks():
    url = request.json.get("url", "")
    if not url.startswith(("http://", "https://")):
        return jsonify({"error": "need http(s) URL"}), 400
    try:
        return jsonify(jwtcore.fetch_jwks_pubkeys(url))
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/forge", methods=["POST"])
def api_forge():
    d = request.json
    try:
        header = json.loads(d["header"])
        payload = json.loads(d["payload"])
    except Exception as e:
        return jsonify({"error": f"bad JSON: {e}"}), 400
    tok = jwtcore.make_token(header, payload, alg_secret=d.get("secret", ""))
    return jsonify({"token": tok})


@app.route("/api/variants", methods=["POST"])
def api_variants():
    d = request.json
    pv = d.get("pollute_values", ["user", "admin"])
    return jsonify({"variants": jwtcore.build_all_variants(
        d.get("token", ""),
        pubkey_pem=d.get("pubkey_pem") or None,
        jku_url=d.get("jku_url") or None,
        x5u_url=d.get("x5u_url") or None,
        pollute_claim=d.get("pollute_claim", "role"),
        pollute_values=pv if isinstance(pv, list) else [v.strip() for v in str(pv).split(",")],
        secret=d.get("secret") or None,
    )})


@app.route("/api/recover", methods=["POST"])
def api_recover():
    tokens = request.json.get("tokens") or []
    tokens = [t for t in tokens if t.strip()]
    logs = []
    result = jwtcore.recover_rsa_pubkey(tokens, log=logs.append)
    return jsonify({**result, "log": logs})


@app.route("/api/attack", methods=["POST"])
def api_attack():
    """Send original + attack tokens to a target, classify responses."""
    d = request.json
    url = d.get("url", "")
    method = d.get("method", "GET").upper()
    placement = d.get("placement", "header")
    header_name = d.get("header_name", "Authorization")
    scheme = d.get("scheme", "Bearer ")
    param_name = d.get("param_name", "access_token")
    cookie_name = d.get("cookie_name", "token")
    extra = d.get("extra_headers") or {}
    logout_url = d.get("logout_url") or ""
    original = d.get("token", "")
    variants = d.get("variants", [])
    timeout = min(float(d.get("timeout", 10)), 30)

    def send(tok, target=url):
        headers = dict(extra)
        params, cookies = {}, {}
        if placement == "cookie":
            cookies[cookie_name] = tok
        elif placement == "query":
            params[param_name] = tok
        else:
            headers[header_name] = scheme + tok
        try:
            r = requests.request(method, target, headers=headers, params=params,
                                 cookies=cookies, timeout=timeout, allow_redirects=False)
            return {"status": r.status_code, "length": len(r.content),
                    "body": r.text[:400], "time_ms": int(r.elapsed.total_seconds() * 1000)}
        except Exception as e:
            return {"error": str(e)}

    baseline = send(original)
    results = [{"name": "baseline (original token)", "category": "baseline",
                "token": original, **baseline}]
    for v in variants:
        r = send(v["token"])
        verdict = "?"
        if "error" not in baseline and "error" not in r:
            if baseline["status"] >= 400 and r["status"] < 400:
                verdict = "VULN — attack token accepted where original was rejected"
            elif baseline["status"] < 400 and r["status"] == baseline["status"] and \
                    abs(r["length"] - baseline["length"]) < 32:
                verdict = ("accepted (validly signed) — review claim semantics"
                           if v.get("signed")
                           else "VULN — invalid token accepted like a valid one")
            elif r["status"] in (401, 403):
                verdict = "rejected"
            elif r["status"] == baseline["status"]:
                verdict = "suspicious — same status, inspect body"
            else:
                verdict = "different — inspect"
        results.append({**v, **r, "verdict": verdict})
        time.sleep(0.05)

    # Revocation check: hit logout_url with the token, then re-test it.
    if logout_url:
        lg = send(original, target=logout_url)
        post = send(original)
        verdict = "?"
        if "error" not in baseline and "error" not in post:
            verdict = ("VULN — token still valid after logout (no revocation)"
                       if post["status"] < 400 and baseline["status"] < 400
                       else "revoked" if post["status"] >= 400 else "inconclusive")
        results.append({"name": f"post-logout reuse (logout→{lg.get('status','ERR')})",
                        "category": "revocation", "token": original,
                        **post, "verdict": verdict})

    # Replay: identical token twice — detect replay detection.
    if d.get("replay"):
        rep = send(original)
        verdict = "?"
        if "error" not in baseline and "error" not in rep:
            verdict = ("replayed (no replay protection observed)"
                       if rep["status"] == baseline["status"] else "rejected on replay")
        results.append({"name": "replay (same token sent again)", "category": "replay",
                        "token": original, **rep, "verdict": verdict})

    return jsonify({"baseline": baseline, "results": results})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5150, debug=False)
