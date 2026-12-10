import os
import secrets
from collections import Counter
from datetime import date

from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, url_for
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

from kev import build_history, fetch_catalog, filter_records, match_watchlist

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))
RESULT_LIMIT = 50

app = Flask(__name__)
# Without SECRET_KEY a random one is used, so logins end when the app restarts.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'app.db')}"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Every POST form must include a CSRF token.
csrf = CSRFProtect(app)

# Database and auth setup
db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    watch_items = db.relationship("WatchItem", backref="user", lazy=True)


class WatchItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor = db.Column(db.String(120), nullable=False)
    product = db.Column(db.String(200), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


with app.app_context():
    db.create_all()


@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.", "error")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("That username is already in use.", "error")
            return redirect(url_for("register"))

        user = User(username=username, password_hash=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()
        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")
        return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    if request.method == "POST":
        vendor = request.form.get("vendor", "").strip()
        product = request.form.get("product", "").strip()
        if vendor and product:
            item = WatchItem(vendor=vendor, product=product, user_id=current_user.id)
            db.session.add(item)
            db.session.commit()
            flash("Watch item added.", "success")
        else:
            flash("Both vendor and product are required.", "error")

    catalog = fetch_catalog()
    records = catalog or []
    vendor_filter = request.args.get("vendor", "").strip()
    product_filter = request.args.get("product", "").strip()
    filtering = bool(vendor_filter or product_filter)
    if filtering:
        found = filter_records(records, vendor_filter, product_filter)
        shown = found[:RESULT_LIMIT]
    else:
        found = records
        shown = records[:8]

    watch_items = WatchItem.query.filter_by(user_id=current_user.id).all()
    matches = match_watchlist(
        records,
        [(item.vendor, item.product) for item in watch_items],
        date.today().isoformat(),
    )
    return render_template(
        "dashboard.html",
        feed_available=catalog is not None,
        total=len(records),
        vulnerabilities=shown,
        found_total=len(found),
        filtering=filtering,
        vendor_filter=vendor_filter,
        product_filter=product_filter,
        watch_items=watch_items,
        matches=matches[:RESULT_LIMIT],
        match_total=len(matches),
        overdue_total=sum(item["overdue"] for item in matches),
        username=current_user.username,
        history=build_history(records),
    )


@app.route("/vendor")
@login_required
def vendor_detail():
    """Show every known exploited vulnerability for one vendor."""
    name = request.args.get("name", "").strip()
    if not name:
        return redirect(url_for("dashboard"))

    view = request.args.get("view", "exploited")
    if view not in ("exploited", "products", "ransomware"):
        view = "exploited"

    catalog = fetch_catalog()
    records = [item for item in catalog or [] if item["vendor"].lower() == name.lower()]
    watched = [
        item.product
        for item in WatchItem.query.filter_by(user_id=current_user.id).all()
        if item.vendor.lower() == name.lower()
    ]
    return render_template(
        "vendor.html",
        vendor=records[0]["vendor"] if records else name,
        records=records,
        feed_available=catalog is not None,
        watched=watched,
        product_counts=Counter(item["product"] for item in records).most_common(),
        ransomware_records=[item for item in records if item["ransomware"] == "Known"],
        view=view,
    )


@app.route("/watch/<int:item_id>/delete", methods=["POST"])
@login_required
def delete_watch_item(item_id):
    item = WatchItem.query.filter_by(id=item_id, user_id=current_user.id).first()
    if item:
        db.session.delete(item)
        db.session.commit()
        flash("Watch item removed.", "success")
    return redirect(url_for("dashboard"))


@app.route("/health")
def health_check():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", port=5000)
