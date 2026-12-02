import os
from collections import Counter

import requests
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
from werkzeug.security import check_password_hash, generate_password_hash

from attack_history import build_history, load_attack_vectors

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key")
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'app.db')}"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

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
    return User.query.get(int(user_id))


with app.app_context():
    db.create_all()


def fetch_vulnerabilities(limit=8):
    """Fetch current known exploited vulnerabilities from CISA.

    Pass limit=None for the whole catalog. Returns None if the feed fails.
    """
    try:
        response = requests.get(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            timeout=12,
        )
        if response.status_code != 200:
            return None

        data = response.json()
        records = data.get("vulnerabilities", [])[:limit]
        results = []
        for item in records:
            results.append(
                {
                    "cve_id": item.get("cveID", "Unknown"),
                    "vendor": item.get("vendorProject", "Unknown"),
                    "product": item.get("product", "Unknown"),
                    "date": item.get("dateAdded", "Unknown"),
                    "description": item.get("shortDescription", "No summary available."),
                    "due_date": item.get("dueDate", "Unknown"),
                    "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
                }
            )
        return results
    except Exception:
        return None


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

    catalog = fetch_vulnerabilities(limit=None) or []
    vulnerabilities = catalog[:8]
    watch_items = WatchItem.query.filter_by(user_id=current_user.id).all()
    return render_template(
        "dashboard.html",
        vulnerabilities=vulnerabilities,
        watch_items=watch_items,
        username=current_user.username,
        history=build_history(catalog, load_attack_vectors()),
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

    catalog = fetch_vulnerabilities(limit=None)
    records = sorted(
        (item for item in catalog or [] if item["vendor"].lower() == name.lower()),
        key=lambda item: item["date"],
        reverse=True,
    )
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


@app.route("/watch/<int:item_id>/delete")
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
    app.run(debug=True, host="0.0.0.0", port=5000)
