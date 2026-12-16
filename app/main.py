"""SupplyChain-Sentinel demo service: the small API the pipeline builds, scans, signs and deploys.

It is deliberately ordinary. The point of this repository is the path code takes to
production, not the service itself.
"""
from __future__ import annotations

import os
import re
import time
import uuid

from flask import Flask, jsonify, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

NOTES: dict[str, dict] = {}
STARTED = time.time()
VERSION = os.environ.get("APP_VERSION", "dev")
TITLE_RE = re.compile(r"^[\w .,:;!?'()-]{1,120}$")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/healthz")
def healthz():
    return jsonify(status="ok", version=VERSION, uptime_s=round(time.time() - STARTED, 1))


@app.get("/api/notes")
def list_notes():
    return jsonify(sorted(NOTES.values(), key=lambda n: n["created"]))


@app.post("/api/notes")
def create_note():
    body = request.get_json(silent=True) or {}
    title = str(body.get("title", "")).strip()
    text = str(body.get("text", ""))[:2000]
    if not TITLE_RE.fullmatch(title):
        return jsonify(error="title must be 1-120 plain characters"), 400
    if len(NOTES) >= 500:
        return jsonify(error="note limit reached"), 429
    note = {"id": uuid.uuid4().hex[:12], "title": title, "text": text, "created": time.time()}
    NOTES[note["id"]] = note
    return jsonify(note), 201


@app.get("/api/notes/<note_id>")
def get_note(note_id: str):
    note = NOTES.get(note_id)
    return (jsonify(note), 200) if note else (jsonify(error="not found"), 404)


@app.delete("/api/notes/<note_id>")
def delete_note(note_id: str):
    return ("", 204) if NOTES.pop(note_id, None) else (jsonify(error="not found"), 404)
