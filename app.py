import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

# Hardcoded secrets (CWE-798)
app.config["SECRET_KEY"] = "dev-secret-key-change-me-12345" # Used by flask for sessions and sign cookies


def init_db(): # function to intialise SQLite database and inserting items and users
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT);
        CREATE TABLE items (id INTEGER PRIMARY KEY, owner TEXT, name TEXT, price REAL);
        INSERT INTO users (username, role) VALUES ('alice', 'user'), ('bob', 'admin');
        INSERT INTO items (owner, name, price) VALUES 
        ('alice', 'Notebook', 5.50),
        ('alice', 'Pen Set', 12.00),
        ('bob', 'Monitor', 240.00),
        ('bob', 'Keyboard', 85.00),
        ('charlie', 'Headphones', 130.00);
    """)
    return conn


db = init_db() # Calling function to initialise the SQLite database


@app.route("/itemvault") # main route
def health():
    return jsonify({"status": "ok"})


# Improper Neutralization of Special Elements used in an SQL Command (CWE-89) and Missing Authorization (CWE-862)
@app.route("/items") # Route to list all items from an user
def list_items():
    owner = request.args.get("owner", "") # Reads owner from the URL
    sql = f"SELECT id, owner, name, price FROM items WHERE owner = '{owner}'"
    rows = db.execute(sql).fetchall()
    return jsonify([dict(r) for r in rows])


# Missing authorization (CWE-862) and Insecure Direct Object Reference (IDOR) (CWE-639)
@app.route("/items/<int:item_id>") # Return a specific item by the ID
def get_item(item_id): # Reads item_id from URL
    row = db.execute(
        "SELECT id, owner, name, price FROM items WHERE id = ?", # Query already parameterized
        (item_id,),
    ).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
