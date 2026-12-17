"""Tiny notes service used as the demo target for appsec-review."""
import os
import sqlite3

from flask import Flask, abort, g, jsonify, request, session

from auth import current_user, login_required

app = Flask(__name__)
app.secret_key = os.environ["NOTES_SECRET_KEY"]
DB_PATH = os.environ.get("NOTES_DB", "notes.db")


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


if __name__ == "__main__":
    app.run()
