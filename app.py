import os
import random
import secrets
import sqlite3
from datetime import date, datetime, timedelta
from functools import wraps
from math import ceil

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "db.sqlite")
PER_PAGE = 8
STATUSES = ["Pending", "Preparing", "Out for Delivery", "Delivered", "Cancelled"]

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS categories(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE, description TEXT);
CREATE TABLE IF NOT EXISTS food_items(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE,
  category_id INTEGER NOT NULL REFERENCES categories(id),
  price REAL NOT NULL CHECK(price > 0), available INTEGER NOT NULL DEFAULT 1,
  description TEXT);
CREATE TABLE IF NOT EXISTS customers(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL COLLATE NOCASE,
  phone TEXT NOT NULL, city TEXT NOT NULL, address TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
  status TEXT NOT NULL, total REAL NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS order_items(
  id INTEGER PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  food_id INTEGER NOT NULL REFERENCES food_items(id),
  quantity INTEGER NOT NULL, price REAL NOT NULL);
"""


# ---------- Database setup and sample data ----------
def init_db():
    con = sqlite3.connect(DB)
    con.execute("PRAGMA foreign_keys = ON")
    con.executescript(SCHEMA)
    if not con.execute("SELECT 1 FROM users").fetchone():
        with con:
            for name, pwd, role in [("admin", "admin123", "admin"),
                                    ("user", "user123", "user")]:
                con.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                            (name, generate_password_hash(pwd), role))
            con.executemany("INSERT INTO categories(name,description) VALUES(?,?)", [
                ("Starters", "Light bites to begin with"),
                ("Main Course", "Hearty curries and rice"),
                ("Fast Food", "Quick and tasty favourites"),
                ("Desserts", "Sweet endings"),
                ("Beverages", "Hot and cold drinks")])
            foods = [("Paneer Tikka", 1, 220), ("Veg Spring Rolls", 1, 160),
                     ("Chicken 65", 1, 240), ("Veg Biryani", 2, 210),
                     ("Chicken Biryani", 2, 280), ("Dal Makhani", 2, 190),
                     ("Margherita Pizza", 3, 250), ("Veg Burger", 3, 120),
                     ("French Fries", 3, 110), ("Gulab Jamun", 4, 90),
                     ("Belgaum Kunda", 4, 130), ("Ice Cream Sundae", 4, 150),
                     ("Masala Chai", 5, 30), ("Filter Coffee", 5, 40),
                     ("Mango Lassi", 5, 80)]
            con.executemany(
                "INSERT INTO food_items(name,category_id,price,description) VALUES(?,?,?,?)",
                [(n, c, p, f"Freshly prepared {n.lower()}") for n, c, p in foods])
            names = ["Aarav Patil", "Diya Kulkarni", "Vivaan Sharma", "Ananya Rao",
                     "Aditya Desai", "Isha Naik", "Rohan Joshi", "Sneha Hegde",
                     "Kabir Shaikh", "Meera Iyer"]
            cities = ["Belagavi", "Hubballi", "Dharwad", "Bengaluru", "Pune"]
            con.executemany(
                "INSERT INTO customers(name,email,phone,city,address) VALUES(?,?,?,?,?)",
                [(n, n.split()[0].lower() + "@example.com", f"900000{i:04d}",
                  cities[i % 5], f"{i + 1}, Main Road") for i, n in enumerate(names)])
            rng = random.Random(42)
            for _ in range(32):
                when = datetime.now() - timedelta(days=rng.randrange(14))
                status = rng.choice(STATUSES + ["Delivered"] * 3)
                order_id = con.execute(
                    "INSERT INTO orders(customer_id,status,total,created_at) VALUES(?,?,0,?)",
                    (rng.randint(1, 10), status,
                     when.strftime("%Y-%m-%d %H:%M"))).lastrowid
                total = 0
                for food_id in rng.sample(range(1, 16), rng.randint(1, 3)):
                    qty, price = rng.randint(1, 3), foods[food_id - 1][2]
                    total += qty * price
                    con.execute(
                        "INSERT INTO order_items(order_id,food_id,quantity,price) VALUES(?,?,?,?)",
                        (order_id, food_id, qty, price))
                con.execute("UPDATE orders SET total=? WHERE id=?", (total, order_id))
    con.close()


# ---------- Helpers ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error):
    con = g.pop("db", None)
    if con:
        con.close()


def query(sql, args=(), one=False):
    cur = db().execute(sql, args)
    return cur.fetchone() if one else cur.fetchall()


def get_or_404(table, record_id):
    row = query(f"SELECT * FROM {table} WHERE id=?", (record_id,), one=True)
    if row is None:
        abort(404)
    return row


def paginate(sql, args):
    total = query(f"SELECT COUNT(*) FROM ({sql})", args, one=True)[0]
    pages = max(1, ceil(total / PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = query(f"{sql} LIMIT ? OFFSET ?", [*args, PER_PAGE, (page - 1) * PER_PAGE])
    return {"rows": rows, "page": page, "pages": pages, "total": total}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)


def field(name, required=True):
    value = request.form.get(name, "").strip()
    if required and not value:
        raise ValueError(f"{name.title()} is required.")
    return value


def record_form(table, record_id, collect, template, endpoint, **context):
    """Shared add/edit handler for categories, food items and customers."""
    record = get_or_404(table, record_id) if record_id else None
    if request.method == "POST":
        try:
            data = collect()
            with db() as con:
                if record_id:
                    sets = ", ".join(f"{col}=?" for col in data)
                    con.execute(f"UPDATE {table} SET {sets} WHERE id=?",
                                [*data.values(), record_id])
                else:
                    marks = ", ".join("?" * len(data))
                    con.execute(f"INSERT INTO {table}({', '.join(data)}) VALUES({marks})",
                                list(data.values()))
            flash("Record saved successfully.", "success")
            return redirect(url_for(endpoint))
        except ValueError as error:
            flash(str(error), "danger")
        except sqlite3.IntegrityError:
            flash("That name or email already exists, or a value is invalid.", "danger")
        record = request.form
    return render_template(template, record=record, editing=bool(record_id), **context)


def remove(table, record_id, endpoint):
    get_or_404(table, record_id)
    try:
        with db() as con:
            con.execute(f"DELETE FROM {table} WHERE id=?", (record_id,))
        flash("Record deleted.", "success")
    except sqlite3.IntegrityError:
        flash("Cannot delete: other records depend on this one.", "danger")
    return redirect(url_for(endpoint))


# ---------- Authentication and pages ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = query("SELECT * FROM users WHERE username=?",
                     (request.form.get("username", "").strip(),), one=True)
        if user and check_password_hash(user["password"], request.form.get("password", "")):
            session.clear()
            session.update(user=user["username"], role=user["role"])
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/home")
@login_required
def home():
    return render_template("home.html")


@app.route("/dashboard")
@login_required
def dashboard():
    one = lambda sql: query(sql, one=True)[0]
    stats = [
        ("Food Items", one("SELECT COUNT(*) FROM food_items"), "egg-fried", ""),
        ("Categories", one("SELECT COUNT(*) FROM categories"), "tags", ""),
        ("Customers", one("SELECT COUNT(*) FROM customers"), "people", ""),
        ("Orders", one("SELECT COUNT(*) FROM orders"), "receipt", ""),
        ("Revenue", round(one("SELECT COALESCE(SUM(total),0) FROM orders "
                              "WHERE status!='Cancelled'")), "cash-stack", "₹"),
        ("Avg. Order", round(one("SELECT COALESCE(AVG(total),0) FROM orders "
                                 "WHERE status!='Cancelled'")), "graph-up", "₹")]

    def series(sql):
        rows = query(sql)
        return {"labels": [r[0] for r in rows], "values": [r[1] for r in rows]}

    days = [date.today() - timedelta(days=i) for i in range(13, -1, -1)]
    daily = dict(query("SELECT date(created_at), SUM(total) FROM orders "
                       "WHERE status!='Cancelled' GROUP BY date(created_at)"))
    charts = {
        "revenue": {"labels": [d.strftime("%d %b") for d in days],
                    "values": [daily.get(d.isoformat(), 0) for d in days]},
        "status": series("SELECT status, COUNT(*) FROM orders GROUP BY status"),
        "top": series("SELECT f.name, SUM(i.quantity) q FROM order_items i "
                      "JOIN food_items f ON f.id=i.food_id "
                      "JOIN orders o ON o.id=i.order_id WHERE o.status!='Cancelled' "
                      "GROUP BY f.id ORDER BY q DESC LIMIT 5"),
        "category": series("SELECT c.name, COUNT(f.id) FROM categories c "
                           "LEFT JOIN food_items f ON f.category_id=c.id GROUP BY c.id")}
    recent = query("SELECT o.*, c.name customer FROM orders o JOIN customers c "
                   "ON c.id=o.customer_id ORDER BY o.created_at DESC LIMIT 5")
    return render_template("dashboard.html", stats=stats, charts=charts, recent=recent)


# ---------- Categories ----------
@app.route("/categories")
@login_required
def category_view():
    sql = ("SELECT c.*, COUNT(f.id) item_count FROM categories c "
           "LEFT JOIN food_items f ON f.category_id=c.id "
           "WHERE c.name LIKE ? GROUP BY c.id")
    usage = request.args.get("usage")
    if usage == "used":
        sql += " HAVING COUNT(f.id) > 0"
    elif usage == "empty":
        sql += " HAVING COUNT(f.id) = 0"
    data = paginate(sql + " ORDER BY c.name", [f"%{request.args.get('q', '')}%"])
    return render_template("category_view.html", data=data)


@app.route("/categories/add", methods=["GET", "POST"])
@app.route("/categories/<int:record_id>/edit", methods=["GET", "POST"])
@admin_required
def category_form(record_id=None):
    collect = lambda: {"name": field("name"),
                       "description": field("description", False)}
    return record_form("categories", record_id, collect,
                       "category_add.html", "category_view")


@app.route("/categories/<int:record_id>/delete", methods=["POST"])
@admin_required
def category_delete(record_id):
    return remove("categories", record_id, "category_view")


# ---------- Food items ----------
@app.route("/foods")
@login_required
def food_view():
    sql = ("SELECT f.*, c.name category FROM food_items f "
           "JOIN categories c ON c.id=f.category_id WHERE f.name LIKE ?")
    args = [f"%{request.args.get('q', '')}%"]
    for key, column in [("category", "f.category_id"), ("available", "f.available")]:
        if request.args.get(key):
            sql += f" AND {column}=?"
            args.append(request.args.get(key, type=int))
    order = {"low": "f.price", "high": "f.price DESC"}.get(
        request.args.get("sort"), "f.name")
    data = paginate(f"{sql} ORDER BY {order}", args)
    categories = query("SELECT * FROM categories ORDER BY name")
    return render_template("food_view.html", data=data, categories=categories)


def collect_food():
    try:
        price = float(field("price"))
        category_id = int(field("category_id"))
    except ValueError:
        raise ValueError("Choose a category and enter a valid price.")
    if not 0 < price <= 100000:
        raise ValueError("Price must be between 0 and 100000.")
    return {"name": field("name"), "category_id": category_id, "price": price,
            "available": 1 if request.form.get("available") == "1" else 0,
            "description": field("description", False)}


@app.route("/foods/add", methods=["GET", "POST"])
@app.route("/foods/<int:record_id>/edit", methods=["GET", "POST"])
@admin_required
def food_form(record_id=None):
    return record_form("food_items", record_id, collect_food, "food_add.html",
                       "food_view",
                       categories=query("SELECT * FROM categories ORDER BY name"))


@app.route("/foods/<int:record_id>/delete", methods=["POST"])
@admin_required
def food_delete(record_id):
    return remove("food_items", record_id, "food_view")


# ---------- Customers ----------
@app.route("/customers")
@login_required
def customer_view():
    like = f"%{request.args.get('q', '')}%"
    sql = "SELECT * FROM customers WHERE (name LIKE ? OR email LIKE ? OR phone LIKE ?)"
    args = [like, like, like]
    if request.args.get("city"):
        sql += " AND city=?"
        args.append(request.args["city"])
    data = paginate(sql + " ORDER BY name", args)
    cities = query("SELECT DISTINCT city FROM customers ORDER BY city")
    return render_template("customer_view.html", data=data, cities=cities)


def collect_customer():
    email, phone = field("email"), field("phone")
    if "@" not in email:
        raise ValueError("Enter a valid email address.")
    if not (phone.isdigit() and len(phone) == 10):
        raise ValueError("Phone must have exactly 10 digits.")
    return {"name": field("name"), "email": email, "phone": phone,
            "city": field("city"), "address": field("address")}


@app.route("/customers/add", methods=["GET", "POST"])
@app.route("/customers/<int:record_id>/edit", methods=["GET", "POST"])
@login_required
def customer_form(record_id=None):
    return record_form("customers", record_id, collect_customer,
                       "customer_add.html", "customer_view")


@app.route("/customers/<int:record_id>/delete", methods=["POST"])
@login_required
def customer_delete(record_id):
    return remove("customers", record_id, "customer_view")


# ---------- Orders ----------
@app.route("/orders")
@login_required
def order_view():
    q = request.args.get("q", "").strip()
    sql = ("SELECT o.*, c.name customer, "
           "GROUP_CONCAT(f.name || ' × ' || i.quantity, ', ') items "
           "FROM orders o JOIN customers c ON c.id=o.customer_id "
           "JOIN order_items i ON i.order_id=o.id "
           "JOIN food_items f ON f.id=i.food_id "
           "WHERE (c.name LIKE ? OR CAST(o.id AS TEXT)=?)")
    args = [f"%{q}%", q.lstrip("#")]
    for key, clause in [("status", "o.status=?"),
                        ("start", "date(o.created_at)>=?"),
                        ("end", "date(o.created_at)<=?")]:
        if request.args.get(key):
            sql += f" AND {clause}"
            args.append(request.args[key])
    data = paginate(sql + " GROUP BY o.id ORDER BY o.created_at DESC, o.id DESC", args)
    return render_template("order_view.html", data=data, statuses=STATUSES)


def save_order(order_id, old_prices, lines):
    status = request.form.get("status")
    try:
        customer_id = int(request.form.get("customer_id", ""))
        cart = {}
        for food_id, qty in lines:
            food_id, qty = int(food_id), int(qty)
            if not 1 <= qty <= 50:
                raise ValueError
            cart[food_id] = cart.get(food_id, 0) + qty
    except ValueError:
        raise ValueError("Choose a customer, food items and quantities from 1 to 50.")
    if not cart or status not in STATUSES:
        raise ValueError("Add at least one item and choose a valid status.")

    rows = []
    for food_id, qty in cart.items():
        price = old_prices.get(food_id)      # keep the price originally charged
        if price is None:
            food = query("SELECT * FROM food_items WHERE id=?", (food_id,), one=True)
            if not food or not food["available"]:
                raise ValueError("A selected food item is unavailable.")
            price = food["price"]
        rows.append((food_id, qty, price))
    total = round(sum(qty * price for _, qty, price in rows), 2)

    with db() as con:
        if order_id:
            con.execute("UPDATE orders SET customer_id=?, status=?, total=? WHERE id=?",
                        (customer_id, status, total, order_id))
            con.execute("DELETE FROM order_items WHERE order_id=?", (order_id,))
        else:
            order_id = con.execute(
                "INSERT INTO orders(customer_id,status,total,created_at) VALUES(?,?,?,?)",
                (customer_id, status, total,
                 datetime.now().strftime("%Y-%m-%d %H:%M"))).lastrowid
        con.executemany(
            "INSERT INTO order_items(order_id,food_id,quantity,price) VALUES(?,?,?,?)",
            [(order_id, *row) for row in rows])


@app.route("/orders/add", methods=["GET", "POST"])
@app.route("/orders/<int:record_id>/edit", methods=["GET", "POST"])
@login_required
def order_form(record_id=None):
    order = get_or_404("orders", record_id) if record_id else None
    items = query("SELECT * FROM order_items WHERE order_id=?", (record_id,))
    old_prices = {i["food_id"]: i["price"] for i in items}
    lines = [(i["food_id"], i["quantity"]) for i in items]
    if request.method == "POST":
        order = request.form
        lines = list(zip(request.form.getlist("food_id"),
                         request.form.getlist("quantity")))
        try:
            save_order(record_id, old_prices, lines)
            flash("Order saved successfully.", "success")
            return redirect(url_for("order_view"))
        except ValueError as error:
            flash(str(error), "danger")
        except sqlite3.IntegrityError:
            flash("The selected customer no longer exists.", "danger")
    return render_template(
        "order_add.html", order=order, lines=lines or [("", 1)],
        old_prices=old_prices, editing=bool(record_id), statuses=STATUSES,
        customers=query("SELECT * FROM customers ORDER BY name"),
        foods=query("SELECT * FROM food_items ORDER BY name"))


@app.route("/orders/<int:record_id>/delete", methods=["POST"])
@login_required
def order_delete(record_id):
    return remove("orders", record_id, "order_view")


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")