import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

# Hardcoded secrets (CWE-798)
app.config["SECRET_KEY"] = "dev-secret-key-change-me-12345"
STRIPE_SECRET_KEY = "sk_test_51MockSecretKeyValue987654321"
DEFAULT_ADMIN_PASSWORD = "ChangeMeInProd2026!"


def init_db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, owner TEXT, name TEXT, price REAL)"
    )
    conn.execute(
        "INSERT INTO users (username, role) VALUES ('alice', 'user'), ('bob', 'admin')"
    )
    conn.execute(
        "INSERT INTO items (owner, name, price) VALUES ('alice', 'Notebook', 5.50), ('bob', 'Monitor', 240.00)"
    )
    conn.commit()
    return conn


db = init_db()


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


# SQL injection via string interpolation (CWE-89)
@app.route("/items")
def list_items():
    owner = request.args.get("owner", "")
    sql = f"SELECT id, owner, name, price FROM items WHERE owner = '{owner}'"
    rows = db.execute(sql).fetchall()
    return jsonify([dict(r) for r in rows])


# Missing authorization / IDOR check (CWE-862 / CWE-639)
@app.route("/items/<int:item_id>")
def get_item(item_id):
    row = db.execute(
        "SELECT id, owner, name, price FROM items WHERE id = ?",
        (item_id,),
    ).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
