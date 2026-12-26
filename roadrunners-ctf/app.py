"""
ROADRUNNERS: GHOST CONVOY
A Hard-difficulty web exploitation CTF challenge.

Vulnerability class: Unicode normalization differential (NFKC compatibility
folding) across three independent validation layers, gated behind a
client-supplied clearance header. Conceptually similar to classic
WAF-bypass research where a front-line filter inspects raw bytes/characters
while a backend component normalizes the input before using it in a
security decision.

Do not expose this source file to players. Deploy only this app; keep
WRITEUP.md and solve.py for organizers / post-event release.
"""

import os
import unicodedata

from flask import Flask, jsonify, redirect, render_template, request, session

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")

FLAG = os.environ.get("FLAG", "OWASP{ghost_convoy_nfkc_override}")

# The literal string the Checkpoint Drone and Dispatch AI are told to
# reject on sight -- and, after normalization, the literal string the
# Corpo Mainframe actually grants clearance for.
GATE_TOKEN = "corpo-admin"
MANIFEST_CODE = "RUNNER-7"


@app.get("/")
def index():
    return render_template("index.html", cleared=bool(session.get("cleared")))


@app.get("/convoy/manifest")
def manifest():
    return render_template("manifest.html")


@app.get("/convoy/status")
def status():
    return jsonify({"ghost_convoy_cleared": bool(session.get("cleared"))})


@app.post("/convoy/checkpoint")
def checkpoint():
    data = request.get_json(silent=True) or {}
    callsign = data.get("callsign", "")
    manifest_code = data.get("manifest_code", "")

    if not isinstance(callsign, str) or not isinstance(manifest_code, str):
        return render_template("rejected.html", reason="drone"), 403

    # --- Layer 1: Checkpoint Drone -----------------------------------
    # Cheap, fast, dumb. Lowercases and scans for the literal gate token.
    if GATE_TOKEN in callsign.lower():
        return render_template("rejected.html", reason="drone"), 403

    # --- Layer 2: Dispatch AI -----------------------------------------
    # Requires a clearance header and re-screens the same raw value the
    # Drone saw, so nothing can be "fixed up" in transit between layers.
    clearance = request.headers.get("X-Convoy-Clearance", "")
    if clearance.upper() != "RUNNER":
        return render_template("rejected.html", reason="dispatch"), 403
    if GATE_TOKEN in callsign.lower():
        return render_template("rejected.html", reason="dispatch"), 403
    if manifest_code != MANIFEST_CODE:
        return render_template("rejected.html", reason="dispatch"), 403

    # --- Layer 3: Corpo Mainframe ---------------------------------------
    # Legacy system. Normalizes the callsign (NFKC) before comparing --
    # a step neither the Drone nor Dispatch AI perform.
    normalized = unicodedata.normalize("NFKC", callsign).strip().lower()
    if normalized == GATE_TOKEN:
        session["cleared"] = True
        return redirect("/convoy/vault")

    return render_template("rejected.html", reason="mainframe"), 403


@app.get("/convoy/vault")
def vault():
    if not session.get("cleared"):
        return render_template("locked.html"), 403
    return render_template("vault.html", flag=FLAG)


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
