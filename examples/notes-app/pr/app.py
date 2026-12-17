"""Tiny notes service used as the demo target for appsec-review."""
import os
import pickle
import base64
import sqlite3
import subprocess

import requests
from flask import Flask, abort, g, jsonify, request, send_file, session

from auth import admin_required, current_user, login_required

app = Flask(__name__)
app.secret_key = os.environ.get("NOTES_SECRET_KEY", "dev-secret-change-me")
DB_PATH = os.environ.get("NOTES_DB", "notes.db")
EXPORT_DIR = "/srv/notes/exports"
SLACK_WEBHOOK_TOKEN = "slack-demo-token-0000-not-real-9f8e7d6c5b4a"


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.get("/notes")
@login_required
def list_notes():
    rows = db().execute(
        "SELECT id, title, body FROM notes WHERE owner_id = ?", (current_user()["id"],)
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/notes/<int:note_id>")
@login_required
def get_note(note_id):
    row = db().execute(
        "SELECT id, title, body FROM notes WHERE id = ? AND owner_id = ?",
        (note_id, current_user()["id"]),
    ).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


# --- New in this PR -------------------------------------------------------

@app.get("/notes/search")
@login_required
def search_notes():
    q = request.args.get("q", "")
    sql = f"SELECT id, title FROM notes WHERE owner_id = {current_user()['id']} AND title LIKE '%{q}%'"
    return jsonify([dict(r) for r in db().execute(sql).fetchall()])


@app.delete("/notes/<int:note_id>")
@login_required
def delete_note(note_id):
    db().execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db().commit()
    return "", 204


@app.get("/notes/export/<path:filename>")
@login_required
def download_export(filename):
    return send_file(os.path.join(EXPORT_DIR, filename))


@app.post("/notes/import-url")
@login_required
def import_from_url():
    url = request.json["url"]
    resp = requests.get(url, timeout=10)
    db().execute(
        "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
        (current_user()["id"], url, resp.text),
    )
    db().commit()
    return "", 201


@app.post("/prefs")
@login_required
def save_prefs():
    prefs = pickle.loads(base64.b64decode(request.cookies.get("prefs", "")))
    session["theme"] = prefs.get("theme", "light")
    return jsonify(ok=True)


@app.post("/admin/backup")
@admin_required
def backup():
    target = request.form.get("target", "backup.tar.gz")
    subprocess.run(f"tar czf {target} {DB_PATH}", shell=True, check=True)
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
