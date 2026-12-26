# Roadrunners: Ghost Convoy

Hard-difficulty web exploitation challenge. Theme: a near-future smuggling
crew ("the Roadrunners") running cargo past a three-layer corpo checkpoint
stack. Vulnerability class: **Unicode normalization differential** (an
NFKC-compatibility-folding bypass of a front-line blocklist), gated behind
a client-supplied clearance header.

## What to ship to players

Deploy everything in this folder **except** `WRITEUP.md` and `solve.py` —
those spoil the solution and are meant for organizers / post-event release.
`app.py` only ever returns templated HTML/JSON to players; it never
exposes its own source, so shipping the folder as-is (minus those two
files) is safe for a black-box challenge.

## Deploy on Render

**Option A — Blueprint (recommended)**
1. Push this folder to a GitHub repo (remove `WRITEUP.md` and `solve.py`
   first, or put them in a separate private repo).
2. In Render: **New → Blueprint**, point it at the repo. `render.yaml`
   does the rest — it installs `requirements.txt`, runs the app with
   gunicorn, and generates a `SECRET_KEY` for you.
3. Change the `FLAG` env var in `render.yaml` (or directly in the Render
   dashboard) to your real competition flag before going live.

**Option B — Manual web service**
1. New → Web Service → connect the repo.
2. Build command: `pip install -r requirements.txt`
3. Start command: `gunicorn app:app`
4. Add environment variables `FLAG` and `SECRET_KEY` in the dashboard.

## Run locally

```bash
pip install -r requirements.txt
FLAG="OWASP{test}" python3 app.py
# serves on http://127.0.0.1:5000
```

## Difficulty notes for organizers

- No source is exposed to players — this is intended as a black-box
  "Expert" challenge. The `/convoy/manifest` ledger gives a fair hint
  (obvious-spelling attempts get caught, upper or lower case) without
  revealing the normalization mechanism.
- If you want to soften the difficulty, you can publish `app.py` (but not
  `WRITEUP.md`/`solve.py`) as a "source provided" variant.
- Swap `GATE_TOKEN` / `MANIFEST_CODE` / `FLAG` in `app.py` if you want a
  fresh instance per event without touching the Unicode mechanic.
