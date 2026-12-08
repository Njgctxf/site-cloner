#!/usr/bin/env python3
"""
store.py - Boutique mono-vendeur intégrée à SiteCloner.

Une seule personne vend ses propres produits (logiciels, templates, packs...) :
catalogue public, fiche produit, paiement Stripe Checkout et téléchargement
sécurisé par jeton. Aucun compte acheteur, aucune commission, aucun vendeur tiers.

Montage : init_store(app) depuis app.py.
Variables d'environnement :
    STRIPE_SECRET_KEY        active le paiement (sinon la boutique reste en vitrine)
    STRIPE_WEBHOOK_SECRET    vérifie les notifications Stripe (recommandé)
    PUBLIC_URL               base des liens de téléchargement (sinon déduite de la requête)
    STORE_ADMIN_USER         utilisateur HTTP Basic de /shop/admin (défaut : admin)
    STORE_ADMIN_PASSWORD     mot de passe admin (sinon ADMIN_PASSWORD)
    STORE_CURRENCY           devise par défaut (défaut : eur)
    STORE_DATA_DIR           stockage (défaut : ./data/store)
    STORE_LINK_TTL_DAYS      validité d'un lien (défaut : 7)
    STORE_MAX_DOWNLOADS      téléchargements par achat (défaut : 10)
    SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASSWORD / SMTP_FROM   envoi du reçu
"""

import csv
import hmac
import io
import ipaddress
import os
import re
import secrets
import shutil
import smtplib
import sqlite3
import time
import unicodedata
import zipfile
from contextlib import closing
from datetime import datetime
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

from flask import (Blueprint, Response, abort, current_app, jsonify, redirect,
                   render_template, request, send_file, url_for)
from werkzeug.utils import secure_filename

store_bp = Blueprint("store", __name__, url_prefix="/shop")

IMAGE_EXT = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".avif"}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------------------------------------------------------------- configuration

def _dir():
    return Path(current_app.config["STORE_DIR"])


def _sub(name):
    p = _dir() / name
    p.mkdir(parents=True, exist_ok=True)
    return p


def _files_dir():
    return _sub("files")


def _media_dir():
    return _sub("media")


def _connect():
    conn = sqlite3.connect(_dir() / "store.db", timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db():
    with closing(_connect()) as conn, conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                tagline TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                price_cents INTEGER NOT NULL DEFAULT 0,
                currency TEXT NOT NULL DEFAULT 'eur',
                demo_url TEXT NOT NULL DEFAULT '',
                cover TEXT NOT NULL DEFAULT '',
                file TEXT NOT NULL DEFAULT '',
                download_name TEXT NOT NULL DEFAULT '',
                published INTEGER NOT NULL DEFAULT 1,
                position INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_id INTEGER NOT NULL,
                email TEXT NOT NULL DEFAULT '',
                amount_cents INTEGER NOT NULL DEFAULT 0,
                currency TEXT NOT NULL DEFAULT 'eur',
                status TEXT NOT NULL DEFAULT 'pending',
                session_id TEXT UNIQUE,
                token TEXT UNIQUE,
                token_expires INTEGER,
                downloads INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                paid_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS orders_product ON orders(product_id);
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL DEFAULT '',
                company TEXT NOT NULL DEFAULT '',
                phone TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'client',
                notes TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL DEFAULT ''
            );
            """
        )
        # Safe additive migrations for existing store.db files
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(products)").fetchall()}
        if "category" not in cols:
            conn.execute("ALTER TABLE products ADD COLUMN category TEXT NOT NULL DEFAULT 'Template'")
        if "source_site_id" not in cols:
            conn.execute("ALTER TABLE products ADD COLUMN source_site_id TEXT NOT NULL DEFAULT ''")


DEFAULT_SETTINGS = {
    "brand_name": "SiteCloner Studio",
    "hero_badge": "Templates & Sites 3D · livraison instantanée",
    "hero_title": "Des sites web d'exception, prêts à lancer.",
    "hero_subtitle": "Templates 3D, landing pages haute conversion et packs créés sur mesure. Paiement sécurisé, téléchargement immédiat, zéro compte à créer.",
    "announcement": "",
    "theme": "blue",
    "support_email": "",
    "footer_text": "Boutique indépendante · produits numériques livrés instantanément.",
    "maintenance": "0",
    "downloads_enabled": "1",
}


def get_settings():
    out = dict(DEFAULT_SETTINGS)
    try:
        if current_app.config.get("TESTING"):
            out["downloads_enabled"] = "1"
    except RuntimeError:
        pass
    try:
        with closing(_connect()) as conn:
            for row in conn.execute("SELECT key, value FROM settings"):
                out[row["key"]] = row["value"]
    except Exception:
        pass
    return out


def save_settings(updates):
    with closing(_connect()) as conn, conn:
        for k, v in updates.items():
            if k in DEFAULT_SETTINGS:
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?)"
                    " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, str(v if v is not None else "")),
                )


def _upsert_client_from_order(email):
    email = (email or "").strip().lower()
    if not email or not EMAIL_RE.match(email):
        return
    now = int(time.time())
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT INTO clients (email, status, created_at, updated_at)"
            " VALUES (?, 'client', ?, ?) ON CONFLICT(email) DO UPDATE SET updated_at = excluded.updated_at",
            (email, now, now),
        )


def _datetimeformat(timestamp):
    try:
        return datetime.fromtimestamp(int(timestamp)).strftime("%d/%m/%Y %H:%M")
    except (TypeError, ValueError, OSError):
        return "—"


@store_bp.app_context_processor
def _store_context():
    return {
        "store_link_ttl": os.environ.get("STORE_LINK_TTL_DAYS", "7"),
        "store_max_downloads": os.environ.get("STORE_MAX_DOWNLOADS", "10"),
        "store_settings": get_settings(),
        "is_store_admin": _is_admin_request(),
    }


def init_store(app, data_dir=None, get_sites=None, get_jobs=None, get_active_servers=None, cloned_dir=None):
    """Monte la boutique sur `app`. `data_dir` force le stockage (tests)."""
    base = Path(data_dir) if data_dir else Path(
        os.environ.get("STORE_DATA_DIR") or (Path(app.root_path) / "data" / "store")
    )
    app.config["STORE_DIR"] = base
    app.config["STORE_PROVIDERS"] = {
        "get_sites": get_sites,
        "get_jobs": get_jobs,
        "get_active_servers": get_active_servers,
        "cloned_dir": Path(cloned_dir) if cloned_dir else None,
    }
    app.config.setdefault(
        "MAX_CONTENT_LENGTH",
        int(os.environ.get("STORE_MAX_UPLOAD_MB", "512")) * 1024 * 1024,
    )
    for sub in ("files", "media"):
        (base / sub).mkdir(parents=True, exist_ok=True)

    app.register_blueprint(store_bp)
    app.jinja_env.globals["money"] = format_money
    app.jinja_env.filters["datetimeformat"] = _datetimeformat
    with app.app_context():
        _init_db()
        if not data_dir and not app.config.get("TESTING"):
            seed_dir = Path(app.root_path) / "seed_store"
            seed_db = seed_dir / "store.db"
            if seed_db.is_file():
                try:
                    with closing(_connect()) as conn:
                        cnt = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
                    if cnt == 0:
                        shutil.copy2(seed_db, base / "store.db")
                        seed_media = seed_dir / "media"
                        if seed_media.is_dir():
                            shutil.copytree(seed_media, base / "media", dirs_exist_ok=True)
                except Exception as exc:
                    print(f"[store] seed copy skipped: {exc}")


# ---------------------------------------------------------------- utilities

def currency_default():
    return (os.environ.get("STORE_CURRENCY") or "eur").lower()


def format_money(cents, currency=None):
    cents = int(cents or 0)
    if cents == 0:
        return "Gratuit"
    cur = (currency or currency_default()).upper()
    value = cents / 100
    if cur == "EUR":
        return f"{value:.2f}".replace(".", ",") + " €"
    if cur == "USD":
        return f"${value:.2f}"
    if cur == "GBP":
        return f"£{value:.2f}"
    return f"{value:.2f} {cur}"


def slugify(text):
    ascii_text = (
        unicodedata.normalize("NFKD", text or "")
        .encode("ascii", "ignore")
        .decode("ascii")
    )
    s = re.sub(r"[^a-z0-9]+", "-", ascii_text.lower()).strip("-")
    return s or "produit"


def _unique_slug(conn, wanted, exclude_id=None):
    base = slugify(wanted)[:80] or "produit"
    slug, n = base, 2
    while True:
        row = conn.execute("SELECT id FROM products WHERE slug = ?", (slug,)).fetchone()
        if not row or (exclude_id and row["id"] == exclude_id):
            return slug
        slug = f"{base}-{n}"
        n += 1


def _parse_price(raw):
    """Accepte « 19,99 », « 19.99 », « 19 € » ; renvoie des centimes."""
    txt = (raw or "").replace("€", "").replace("$", "").replace("£", "").strip()
    txt = txt.replace(" ", "").replace(",", ".")
    if not txt:
        return 0
    try:
        return max(0, int(round(float(txt) * 100)))
    except ValueError:
        return None


def _parse_int(raw, default=0):
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _public_base():
    base = (os.environ.get("PUBLIC_URL") or "").strip().rstrip("/")
    if base:
        return base
    try:
        return request.host_url.rstrip("/")
    except RuntimeError:
        return ""


def download_url(token):
    return f"{_public_base()}{url_for('store.download', token=token)}"


def _stripe_ready():
    return bool((os.environ.get("STRIPE_SECRET_KEY") or "").strip())


def _stripe():
    import stripe

    stripe.api_key = os.environ["STRIPE_SECRET_KEY"].strip()
    return stripe


def _admin_password():
    return (
        os.environ.get("STORE_ADMIN_PASSWORD")
        or os.environ.get("ADMIN_PASSWORD")
        or os.environ.get("APP_PASSWORD")
        or ""
    ).strip()


def _admin_user():
    return (
        os.environ.get("STORE_ADMIN_USER")
        or os.environ.get("ADMIN_USER")
        or os.environ.get("APP_USER")
        or "admin"
    ).strip()


def _is_local_request():
    """Admin sans mot de passe : uniquement depuis la machine ou le réseau local."""
    addr = request.remote_addr or ""
    if addr in ("127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(addr).is_private
    except ValueError:
        return False


def _is_admin_request():
    pw = _admin_password()
    if not pw:
        return _is_local_request()
    auth = request.authorization
    return bool(
        auth
        and hmac.compare_digest(auth.username or "", _admin_user())
        and hmac.compare_digest(auth.password or "", pw)
    )


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        pw = _admin_password()
        if not pw:
            if _is_local_request():
                return fn(*args, **kwargs)
            abort(403, "Définis STORE_ADMIN_PASSWORD pour administrer la boutique à distance.")
        if not _is_admin_request():
            return Response(
                "Authentification vendeur requise",
                401,
                {"WWW-Authenticate": 'Basic realm="Boutique SiteCloner"'},
            )
        return fn(*args, **kwargs)

    return wrapper


def _same_origin():
    origin = request.headers.get("Origin")
    if origin:
        return origin.rstrip("/") == request.host_url.rstrip("/")
    referer = request.headers.get("Referer")
    if referer:
        return referer.startswith(request.host_url)
    return True


def _guard_post():
    if not _same_origin():
        abort(403, "Origine invalide.")


# ---------------------------------------------------------------- data access

def get_product(slug, include_hidden=False):
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM products WHERE slug = ?", (slug,)).fetchone()
    if not row:
        return None
    if not row["published"] and not include_hidden:
        return None
    return dict(row)


def get_product_by_id(pid):
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    return dict(row) if row else None


def list_products(include_hidden=False):
    sql = "SELECT * FROM products"
    if not include_hidden:
        sql += " WHERE published = 1"
    sql += " ORDER BY position ASC, created_at DESC"
    with closing(_connect()) as conn:
        return [dict(r) for r in conn.execute(sql)]


def _create_order(product, email=""):
    now = int(time.time())
    clean_email = (email or "").strip()
    with closing(_connect()) as conn, conn:
        cur = conn.execute(
            "INSERT INTO orders (product_id, email, amount_cents, currency, status, created_at)"
            " VALUES (?, ?, ?, ?, 'pending', ?)",
            (product["id"], clean_email, product["price_cents"],
             product["currency"], now),
        )
        oid = cur.lastrowid
    if clean_email:
        _upsert_client_from_order(clean_email)
    return oid


def fulfill_order(order_id):
    """Marque une commande payée et crée son lien de téléchargement (idempotent)."""
    now = int(time.time())
    newly_paid = False
    with closing(_connect()) as conn, conn:
        order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        if not order:
            return None
        if order["status"] != "paid":
            newly_paid = True
            token = secrets.token_urlsafe(32)
            ttl = int(os.environ.get("STORE_LINK_TTL_DAYS", "7") or 7)
            conn.execute(
                "UPDATE orders SET status = 'paid', token = ?, token_expires = ?, paid_at = ?"
                " WHERE id = ?",
                (token, now + ttl * 86400, now, order_id),
            )
            order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        product = conn.execute(
            "SELECT * FROM products WHERE id = ?", (order["product_id"],)
        ).fetchone()
    result = dict(order)
    if result.get("email"):
        _upsert_client_from_order(result["email"])
    if product:
        result["product_title"] = product["title"]
        if newly_paid:
            _send_receipt(result, product)
    return result


def _send_receipt(order, product):
    host = (os.environ.get("SMTP_HOST") or "").strip()
    email = (order.get("email") or "").strip()
    if not host or not email or not order.get("token"):
        return False
    link = download_url(order["token"])
    body = (
        f"Merci pour ton achat : {product['title']}\n\n"
        f"Télécharge ton fichier ici :\n{link}\n\n"
        f"Lien valable {os.environ.get('STORE_LINK_TTL_DAYS', '7')} jours, "
        f"{os.environ.get('STORE_MAX_DOWNLOADS', '10')} téléchargements.\n"
    )
    try:
        msg = EmailMessage()
        msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER", "")
        msg["To"] = email
        msg["Subject"] = f"Ton achat : {product['title']}"
        msg.set_content(body)
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", 587)), timeout=15) as s:
            s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(msg)
        return True
    except Exception as exc:  # pragma: no cover - dépend du serveur SMTP
        print(f"[store] email failed: {exc}")
        return False


def _save_upload(file_storage, folder):
    if not file_storage or not file_storage.filename:
        return None
    original = Path(file_storage.filename).name
    safe = secure_filename(original) or "fichier"
    target = folder / safe
    n = 2
    while target.exists():
        target = folder / f"{Path(safe).stem}-{n}{Path(safe).suffix}"
        n += 1
    file_storage.save(target)
    return target.name, original


# ---------------------------------------------------------------- catalogue

@store_bp.route("/")
def index():
    settings = get_settings()
    is_admin = _is_admin_request()
    if settings.get("maintenance") == "1" and not is_admin:
        return render_template(
            "store_index.html",
            products=[],
            categories=[],
            admin=False,
            maintenance=True,
        ), 503
    products = list_products()
    categories = sorted({
        (p.get("category") or "Template").strip()
        for p in products
        if (p.get("category") or "").strip()
    })
    return render_template(
        "store_index.html",
        products=products,
        categories=categories,
        admin=is_admin,
        maintenance=False,
    )


@store_bp.route("/p/<slug>")
def product_page(slug):
    settings = get_settings()
    is_admin = _is_admin_request()
    if settings.get("maintenance") == "1" and not is_admin:
        return render_template(
            "store_index.html",
            products=[],
            categories=[],
            admin=False,
            maintenance=True,
        ), 503
    product = get_product(slug, include_hidden=is_admin)
    if not product:
        abort(404)
    return render_template(
        "store_product.html",
        product=product,
        stripe_ready=_stripe_ready(),
        admin=is_admin,
    )


@store_bp.route("/p/<slug>/free", methods=["POST"])
def free_download(slug):
    _guard_post()
    if get_settings().get("downloads_enabled") != "1":
        abort(403, "Le téléchargement du code source est temporairement désactivé.")
    product = get_product(slug)
    if not product:
        abort(404)
    if int(product["price_cents"]) != 0:
        abort(400)
    if not product["file"]:
        abort(409, "Aucun fichier n'est attaché à ce produit.")
    order = fulfill_order(_create_order(product))
    return redirect(url_for("store.download", token=order["token"]))


@store_bp.route("/p/<slug>/buy", methods=["POST"])
def buy(slug):
    _guard_post()
    if get_settings().get("downloads_enabled") != "1":
        abort(403, "Le téléchargement du code source est temporairement désactivé.")
    product = get_product(slug)
    if not product:
        abort(404)
    price = int(product["price_cents"])
    if price == 0:
        return free_download(slug)

    email = (request.form.get("email") or "").strip()
    if not EMAIL_RE.match(email):
        return render_template(
            "store_product.html",
            product=product,
            stripe_ready=_stripe_ready(),
            admin=_is_admin_request(),
            error="Indique une adresse email valide pour recevoir ton lien.",
            email=email,
        ), 400

    if not _stripe_ready():
        return render_template(
            "store_product.html",
            product=product,
            stripe_ready=False,
            admin=_is_admin_request(),
            error="Le paiement en ligne n'est pas encore activé sur cette boutique.",
        ), 503

    order_id = _create_order(product, email)
    try:
        stripe = _stripe()
        session = stripe.checkout.Session.create(
            mode="payment",
            customer_email=email,
            client_reference_id=str(order_id),
            line_items=[{
                "quantity": 1,
                "price_data": {
                    "currency": product["currency"],
                    "unit_amount": price,
                    "product_data": {
                        "name": product["title"],
                        "description": (product["tagline"] or "")[:300],
                    },
                },
            }],
            metadata={"order_id": str(order_id), "product_id": str(product["id"])},
            success_url=_public_base() + url_for("store.success") + "?session_id={CHECKOUT_SESSION_ID}",
            cancel_url=_public_base() + url_for("store.product_page", slug=product["slug"]),
        )
    except Exception as exc:
        current_app.logger.exception("Stripe checkout failed")
        return render_template(
            "store_product.html",
            product=product,
            stripe_ready=True,
            admin=_is_admin_request(),
            error=f"Le paiement n'a pas pu démarrer : {exc}",
            email=email,
        ), 502

    with closing(_connect()) as conn, conn:
        conn.execute("UPDATE orders SET session_id = ? WHERE id = ?", (session.id, order_id))
    return redirect(session.url, code=303)


@store_bp.route("/success")
def success():
    session_id = (request.args.get("session_id") or "").strip()
    if not session_id:
        return render_template("store_success.html", state="error",
                               message="Session de paiement manquante."), 400

    order = None
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM orders WHERE session_id = ?", (session_id,)).fetchone()
        order = dict(row) if row else None

    if order and order["status"] == "paid":
        return render_template("store_success.html", state="paid", order=order,
                               link=download_url(order["token"]),
                               emailed=_order_emailed(order))

    if not _stripe_ready():
        return render_template("store_success.html", state="pending",
                               message="Paiement en cours de confirmation.")

    try:
        stripe = _stripe()
        session = stripe.checkout.Session.retrieve(session_id)
    except Exception as exc:
        current_app.logger.exception("Stripe retrieve failed")
        return render_template("store_success.html", state="error",
                               message=f"Impossible de vérifier le paiement : {exc}"), 502

    if session.get("payment_status") != "paid":
        return render_template("store_success.html", state="pending",
                               message="Le paiement n'est pas encore confirmé. Recharge la page dans un instant.")

    order_id = (session.get("metadata") or {}).get("order_id")
    if order_id:
        order = fulfill_order(int(order_id))
    if not order:
        return render_template("store_success.html", state="error",
                               message="Commande introuvable. Contacte le vendeur avec ton reçu Stripe."), 404
    order = dict(order)
    return render_template("store_success.html", state="paid", order=order,
                           link=download_url(order["token"]), emailed=_order_emailed(order))


def _order_emailed(order):
    return bool(order.get("email") and (os.environ.get("SMTP_HOST") or "").strip())


@store_bp.route("/webhook", methods=["POST"])
def webhook():
    secret = (os.environ.get("STRIPE_WEBHOOK_SECRET") or "").strip()
    if not secret:
        return jsonify({"error": "webhook secret not configured"}), 503
    if not _stripe_ready():
        return jsonify({"error": "stripe not configured"}), 503

    payload = request.get_data()
    sig = request.headers.get("Stripe-Signature", "")
    try:
        stripe = _stripe()
        event = stripe.Webhook.construct_event(payload, sig, secret)
    except Exception as exc:
        return jsonify({"error": f"invalid signature: {exc}"}), 400

    if event["type"] in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        session = event["data"]["object"]
        if session.get("payment_status") == "paid":
            order_id = (session.get("metadata") or {}).get("order_id")
            if order_id:
                fulfill_order(int(order_id))
    return jsonify({"received": True})


@store_bp.route("/download/<token>")
def download(token):
    if get_settings().get("downloads_enabled") != "1":
        return render_template(
            "store_success.html",
            state="error",
            message="Le téléchargement du code source est temporairement désactivé. Seul l'aperçu en ligne est disponible.",
        ), 403
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT o.*, p.title AS product_title, p.file AS product_file,"
            " p.download_name AS download_name FROM orders o"
            " JOIN products p ON p.id = o.product_id WHERE o.token = ?",
            (token,),
        ).fetchone()
        if not row:
            abort(404, "Lien de téléchargement introuvable.")
        order = dict(row)
        if order["status"] != "paid":
            abort(403, "Cette commande n'est pas payée.")
        if order["token_expires"] and time.time() > order["token_expires"]:
            return render_template("store_success.html", state="error",
                                   message="Ce lien de téléchargement a expiré. Contacte le vendeur."), 410
        max_dl = int(os.environ.get("STORE_MAX_DOWNLOADS", "10") or 10)
        if max_dl and order["downloads"] >= max_dl:
            return render_template("store_success.html", state="error",
                                   message="Nombre maximal de téléchargements atteint. Contacte le vendeur."), 410
        if not order["product_file"]:
            return render_template("store_success.html", state="error",
                                   message="Aucun fichier n'est attaché à ce produit. Contacte le vendeur."), 409

        pid_dir = (_files_dir() / str(order["product_id"])).resolve()
        target = (pid_dir / order["product_file"]).resolve()
        if pid_dir not in target.parents or not target.is_file():
            abort(404, "Fichier introuvable.")
        conn.execute("UPDATE orders SET downloads = downloads + 1 WHERE id = ?", (order["id"],))
        conn.commit()

    return send_file(
        str(target),
        as_attachment=True,
        download_name=order["download_name"] or target.name,
        conditional=True,
    )


@store_bp.route("/media/<int:pid>/<path:filename>")
def media(pid, filename):
    folder = (_media_dir() / str(pid)).resolve()
    target = (folder / filename).resolve()
    if folder not in target.parents or not target.is_file():
        abort(404)
    resp = send_file(str(target), conditional=True, max_age=3600)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


# ---------------------------------------------------------------- admin

def _admin_products():
    return list_products(include_hidden=True)


def _admin_orders(limit=200):
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT o.*, p.title AS product_title, p.slug AS product_slug FROM orders o"
            " LEFT JOIN products p ON p.id = o.product_id"
            " ORDER BY o.created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def _sync_clients_from_orders():
    now = int(time.time())
    with closing(_connect()) as conn, conn:
        rows = conn.execute(
            "SELECT DISTINCT lower(trim(email)) AS em FROM orders WHERE trim(email) != ''"
        ).fetchall()
        for r in rows:
            em = r["em"]
            if em and EMAIL_RE.match(em):
                conn.execute(
                    "INSERT OR IGNORE INTO clients (email, status, created_at, updated_at)"
                    " VALUES (?, 'client', ?, ?)",
                    (em, now, now),
                )


def _admin_clients():
    _sync_clients_from_orders()
    with closing(_connect()) as conn:
        rows = conn.execute(
            """
            SELECT c.*,
                   COUNT(o.id) AS orders_count,
                   SUM(CASE WHEN o.status = 'paid' THEN 1 ELSE 0 END) AS paid_orders,
                   COALESCE(SUM(CASE WHEN o.status = 'paid' THEN o.amount_cents ELSE 0 END), 0) AS total_cents,
                   MAX(o.created_at) AS last_order_at
            FROM clients c
            LEFT JOIN orders o ON lower(trim(o.email)) = lower(trim(c.email))
            GROUP BY c.id
            ORDER BY total_cents DESC, c.updated_at DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def _cloned_sites_for_admin(products):
    providers = current_app.config.get("STORE_PROVIDERS") or {}
    get_sites = providers.get("get_sites")
    get_active_servers = providers.get("get_active_servers")
    cloned_dir = providers.get("cloned_dir")
    if not callable(get_sites):
        return []
    try:
        manifest = get_sites() or {}
    except Exception:
        manifest = {}
    try:
        active = (get_active_servers() if callable(get_active_servers) else {}) or {}
    except Exception:
        active = {}
    by_source = {}
    for p in products:
        sid = (p.get("source_site_id") or "").strip()
        if sid:
            by_source[sid] = p

    sites = []
    for site_id, info in manifest.items():
        item = dict(info) if isinstance(info, dict) else {}
        item["id"] = site_id
        srv = active.get(site_id)
        item["active_port"] = srv.get("port") if isinstance(srv, dict) else None
        has_cover = False
        if cloned_dir:
            sdir = Path(cloned_dir) / site_id
            has_cover = _find_site_cover(sdir) is not None
        item["has_cover"] = has_cover
        item["linked_product"] = by_source.get(site_id)
        sites.append(item)
    sites.sort(key=lambda s: str(s.get("cloned_at") or ""), reverse=True)
    return sites


def _jobs_for_admin():
    providers = current_app.config.get("STORE_PROVIDERS") or {}
    get_jobs = providers.get("get_jobs")
    if not callable(get_jobs):
        return []
    try:
        items = list(get_jobs() or [])
    except Exception:
        return []
    items.sort(key=lambda j: str(j.get("created_at") or j.get("started_at") or ""), reverse=True)
    return items[:40]


def _admin_accounts(cloned_sites):
    """Return all registered user accounts with their cloned sites (never exposing raw password hashes)."""
    sites_by_user = {}
    for s in cloned_sites or []:
        uid = (s.get("user_id") or "").strip()
        if uid:
            sites_by_user.setdefault(uid, []).append({
                "id": s.get("id"),
                "domain": s.get("domain") or s.get("url") or s.get("id"),
                "url": s.get("url") or "",
                "date": s.get("date") or "",
                "total_files": s.get("total_files") or 0,
            })
    try:
        from security.database import get_connection
        conn = get_connection()
    except Exception:
        return []
    try:
        rows = conn.execute(
            "SELECT user_id, email, username, display_name, password_hash, company, role, is_active, created_at, last_login_at"
            " FROM users ORDER BY created_at DESC"
        ).fetchall()
    except Exception:
        return []
    finally:
        conn.close()
    out = []
    for r in rows:
        uid = r["user_id"]
        out.append({
            "user_id": uid,
            "email": r["email"],
            "username": r["username"],
            "display_name": r["display_name"] or r["username"],
            "company": r["company"] or "",
            "role": r["role"] or "user",
            "is_active": bool(r["is_active"]),
            "has_password": bool(r["password_hash"]),
            "created_at": (r["created_at"] or "")[:16].replace("T", " "),
            "last_login_at": (r["last_login_at"] or "")[:16].replace("T", " "),
            "sites": sites_by_user.get(uid, []),
        })
    return out


def _admin_user_detail(uid, cloned_sites, orders):
    """Return full account info, cloned sites, and matching orders for one user_id."""
    try:
        from security.database import get_connection
        conn = get_connection()
    except Exception:
        return None
    try:
        r = conn.execute(
            "SELECT user_id, email, username, display_name, password_hash, bio, company, website,"
            " role, is_active, created_at, last_login_at"
            " FROM users WHERE user_id = ?",
            (uid,),
        ).fetchone()
    finally:
        conn.close()
    if not r:
        return None
    user_sites = [
        {
            "id": s.get("id"),
            "domain": s.get("domain") or s.get("url") or s.get("id"),
            "title": s.get("title") or s.get("domain") or s.get("id"),
            "url": s.get("url") or "",
            "date": s.get("date") or "",
            "total_pages": s.get("total_pages") or 0,
            "total_files": s.get("total_files") or 0,
            "total_size": s.get("total_size") or 0,
            "has_cover": bool(s.get("has_cover")),
        }
        for s in (cloned_sites or [])
        if (s.get("user_id") or "").strip() == uid
    ]
    email_low = (r["email"] or "").strip().lower()
    user_orders = [o for o in (orders or []) if (o.get("email") or "").strip().lower() == email_low]
    name = r["display_name"] or r["username"]
    initials = "".join(p[0].upper() for p in str(name).split()[:2]) or "U"
    return {
        "user_id": uid,
        "email": r["email"],
        "username": r["username"],
        "display_name": name,
        "initials": initials,
        "bio": r["bio"] or "",
        "company": r["company"] or "",
        "website": r["website"] or "",
        "role": r["role"] or "user",
        "is_active": bool(r["is_active"]),
        "has_password": bool(r["password_hash"]),
        "created_at": (r["created_at"] or "")[:16].replace("T", " "),
        "last_login_at": (r["last_login_at"] or "")[:16].replace("T", " "),
        "sites": user_sites,
        "orders": user_orders,
    }


def _admin_stats(products, orders, clients, cloned_sites, jobs):
    paid = [o for o in orders if o.get("status") == "paid"]
    pending = [o for o in orders if o.get("status") != "paid"]
    revenue_cents = sum(int(o.get("amount_cents") or 0) for o in paid)
    total_downloads = sum(int(o.get("downloads") or 0) for o in orders)
    published_products = sum(1 for p in products if p.get("published"))
    running_servers = sum(1 for s in cloned_sites if s.get("active_port"))
    published_sites = sum(1 for s in cloned_sites if s.get("linked_product"))
    active_jobs = sum(1 for j in jobs if j.get("status") in ("running", "queued", "cloning"))
    vip_clients = sum(1 for c in clients if c.get("status") == "vip")
    cur = currency_default()
    return {
        "revenue_cents": revenue_cents,
        "revenue_formatted": format_money(revenue_cents, cur) if revenue_cents else "0,00 €",
        "paid_orders": len(paid),
        "pending_orders": len(pending),
        "total_orders": len(orders),
        "total_downloads": total_downloads,
        "published_products": published_products,
        "draft_products": len(products) - published_products,
        "total_products": len(products),
        "total_clients": len(clients),
        "vip_clients": vip_clients,
        "total_sites": len(cloned_sites),
        "running_servers": running_servers,
        "published_sites": published_sites,
        "active_jobs": active_jobs,
        "total_jobs": len(jobs),
    }


def _pct_delta(cur_val, prev_val):
    """Return signed integer percentage delta or None when no prior baseline exists."""
    if prev_val <= 0:
        return 100 if cur_val > 0 else None
    return round(((cur_val - prev_val) / prev_val) * 100)


def _admin_analytics(products, orders, clients):
    """Compute real KPI deltas, sales time-series (today/7d/30d), breakdown, top products, and alerts."""
    from datetime import datetime, timedelta
    cur = currency_default()
    now_ts = int(time.time())
    day_sec = 86400
    cur_start = now_ts - 30 * day_sec
    prev_start = now_ts - 60 * day_sec

    paid = [o for o in orders if o.get("status") == "paid"]
    rev_cur = sum(int(o.get("amount_cents") or 0) for o in paid if int(o.get("paid_at") or o.get("created_at") or 0) >= cur_start)
    rev_prev = sum(int(o.get("amount_cents") or 0) for o in paid if prev_start <= int(o.get("paid_at") or o.get("created_at") or 0) < cur_start)

    ord_cur = [o for o in orders if int(o.get("created_at") or 0) >= cur_start]
    ord_prev = [o for o in orders if prev_start <= int(o.get("created_at") or 0) < cur_start]

    cli_cur = sum(1 for c in clients if int(c.get("created_at") or 0) >= cur_start)
    cli_prev = sum(1 for c in clients if prev_start <= int(c.get("created_at") or 0) < cur_start)

    total_rev_cents = sum(int(o.get("amount_cents") or 0) for o in paid)
    aov_cents = round(total_rev_cents / len(paid)) if paid else 0
    paid_cur = [o for o in paid if int(o.get("paid_at") or o.get("created_at") or 0) >= cur_start]
    paid_prev = [o for o in paid if prev_start <= int(o.get("paid_at") or o.get("created_at") or 0) < cur_start]
    aov_cur = round(rev_cur / len(paid_cur)) if paid_cur else 0
    aov_prev = round(rev_prev / len(paid_prev)) if paid_prev else 0

    now_dt = datetime.fromtimestamp(now_ts)
    today_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)

    # 1. Today: 8 x 3-hour buckets
    today_series = []
    for i in range(8):
        b_start = (today_start + timedelta(hours=i * 3)).timestamp()
        b_end = (today_start + timedelta(hours=(i + 1) * 3)).timestamp()
        b_orders = [o for o in paid if b_start <= int(o.get("paid_at") or o.get("created_at") or 0) < b_end]
        today_series.append({
            "label": f"{i * 3:02d}h",
            "amount": round(sum(int(o.get("amount_cents") or 0) for o in b_orders) / 100, 2),
            "count": len(b_orders),
        })

    # 2. 7d and 30d daily buckets
    def _daily_series(days):
        out = []
        for offset in range(days - 1, -1, -1):
            d = today_start - timedelta(days=offset)
            d_start = d.timestamp()
            d_end = (d + timedelta(days=1)).timestamp()
            d_orders = [o for o in paid if d_start <= int(o.get("paid_at") or o.get("created_at") or 0) < d_end]
            out.append({
                "label": d.strftime("%d/%m"),
                "amount": round(sum(int(o.get("amount_cents") or 0) for o in d_orders) / 100, 2),
                "count": len(d_orders),
            })
        return out

    # 3. Category & product breakdown
    prod_by_id = {p["id"]: p for p in products}
    cat_totals = {}
    prod_totals = {}
    for o in paid:
        pid = o.get("product_id")
        p = prod_by_id.get(pid) or {}
        cat = (p.get("category") or "Template").strip() or "Template"
        amt = int(o.get("amount_cents") or 0)
        cat_totals[cat] = cat_totals.get(cat, 0) + amt
        entry = prod_totals.setdefault(pid, {
            "id": pid,
            "title": o.get("product_title") or p.get("title") or f"Produit #{pid}",
            "category": cat,
            "sales": 0,
            "revenue_cents": 0,
        })
        entry["sales"] += 1
        entry["revenue_cents"] += amt

    # Fall back to catalog breakdown by category if no paid sales yet
    if not cat_totals and products:
        for p in products:
            cat = (p.get("category") or "Template").strip() or "Template"
            cat_totals[cat] = cat_totals.get(cat, 0) + 1
        breakdown_mode = "catalog"
    else:
        breakdown_mode = "sales"

    palette = ["#7c5cff", "#38bdf8", "#34d399", "#fbbf24", "#f472b6", "#fb7185"]
    cat_sum = sum(cat_totals.values()) or 1
    categories = []
    for idx, (name, val) in enumerate(sorted(cat_totals.items(), key=lambda x: -x[1])[:6]):
        categories.append({
            "name": name,
            "value": round(val / 100, 2) if breakdown_mode == "sales" else val,
            "formatted": format_money(val, cur) if breakdown_mode == "sales" else f"{val} prod.",
            "pct": round((val / cat_sum) * 100),
            "color": palette[idx % len(palette)],
        })

    top_products = sorted(prod_totals.values(), key=lambda x: (-x["revenue_cents"], -x["sales"]))[:5]
    for tp in top_products:
        tp["revenue_formatted"] = format_money(tp["revenue_cents"], cur)

    # 4. Actionable alerts
    missing_file = sum(1 for p in products if p.get("published") and not p.get("file"))
    pending_pay = sum(1 for o in orders if o.get("status") not in ("paid", "cancelled", "refunded"))
    to_deliver = sum(1 for o in paid if int(o.get("downloads") or 0) == 0)
    draft_count = sum(1 for p in products if not p.get("published"))
    alerts = []
    if pending_pay:
        alerts.append({"level": "warn", "title": f"{pending_pay} paiement(s) en attente", "desc": "Commandes non encore réglées ou à vérifier.", "tab": "orders"})
    if to_deliver:
        alerts.append({"level": "info", "title": f"{to_deliver} commande(s) payée(s) à suivre", "desc": "Lien de téléchargement pas encore utilisé par le client.", "tab": "orders"})
    if missing_file:
        alerts.append({"level": "danger", "title": f"{missing_file} produit(s) publié(s) sans fichier", "desc": "Ajoute une archive ZIP livrable (équivalent stock manquant).", "tab": "products"})
    if draft_count:
        alerts.append({"level": "info", "title": f"{draft_count} produit(s) en brouillon", "desc": "Prêts à être publiés sur la boutique.", "tab": "products"})

    return {
        "aov_formatted": format_money(aov_cents, cur) if aov_cents else "0,00 €",
        "revenue_delta": _pct_delta(rev_cur, rev_prev),
        "orders_delta": _pct_delta(len(ord_cur), len(ord_prev)),
        "clients_delta": _pct_delta(cli_cur, cli_prev),
        "aov_delta": _pct_delta(aov_cur, aov_prev),
        "series": {
            "today": today_series,
            "7d": _daily_series(7),
            "30d": _daily_series(30),
        },
        "categories": categories,
        "breakdown_mode": breakdown_mode,
        "top_products": top_products,
        "alerts": alerts,
    }


def _readiness_checks(products, settings):
    has_pw = bool(_admin_password())
    has_stripe = _stripe_ready()
    has_webhook = bool((os.environ.get("STRIPE_WEBHOOK_SECRET") or "").strip())
    pub_url = (os.environ.get("PUBLIC_URL") or "").strip()
    has_public_url = bool(pub_url)
    has_smtp = bool((os.environ.get("SMTP_HOST") or "").strip())
    has_live_product = any(p.get("published") and p.get("file") for p in products)
    not_maintenance = settings.get("maintenance") != "1"

    checks = [
        {
            "key": "password",
            "label": "Mot de passe administrateur actif",
            "ok": has_pw,
            "severity": "required",
            "env": "STORE_ADMIN_PASSWORD ou APP_PASSWORD",
            "hint": "Protège /shop/admin et le cloneur avant toute mise en ligne publique.",
        },
        {
            "key": "product",
            "label": "Au moins 1 produit publié avec fichier livrable",
            "ok": has_live_product,
            "severity": "required",
            "env": "Onglet Sites clonés ou Produits",
            "hint": "Publie un site cloné en 1 clic ou ajoute un fichier ZIP sur un produit.",
        },
        {
            "key": "stripe",
            "label": "Paiement Stripe configuré",
            "ok": has_stripe,
            "severity": "required",
            "env": "STRIPE_SECRET_KEY (sk_test_... pour tester, sk_live_... en prod)",
            "hint": "Permet le paiement carte bancaire et Apple Pay / Google Pay.",
        },
        {
            "key": "webhook",
            "label": "Webhook Stripe sécurisé",
            "ok": has_webhook,
            "severity": "recommended",
            "env": "STRIPE_WEBHOOK_SECRET → /shop/webhook",
            "hint": "Garantit la livraison même si l'acheteur ferme son navigateur après paiement.",
        },
        {
            "key": "public_url",
            "label": "Domaine public (HTTPS) renseigné",
            "ok": has_public_url,
            "severity": "recommended",
            "env": "PUBLIC_URL=https://ton-domaine.com",
            "hint": "Utilisé pour les retours Stripe et les liens de téléchargement par email.",
        },
        {
            "key": "smtp",
            "label": "Envoi automatique des reçus par email",
            "ok": has_smtp,
            "severity": "recommended",
            "env": "SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASSWORD / SMTP_FROM",
            "hint": "Envoie automatiquement le lien de téléchargement après chaque vente.",
        },
        {
            "key": "maintenance",
            "label": "Boutique ouverte aux visiteurs",
            "ok": not_maintenance,
            "severity": "required",
            "env": "Onglet Paramètres → Mode maintenance",
            "hint": "Désactive le mode maintenance lorsque tu es prêt à accueillir tes clients.",
        },
    ]
    passed = sum(1 for c in checks if c["ok"])
    score = int(round((passed / len(checks)) * 100)) if checks else 100
    return checks, score


def _package_cloned_site_zip(site_dir, dest_zip):
    site_dir = Path(site_dir).resolve()
    skip_dirs = {".git", "__pycache__", "node_modules"}
    with zipfile.ZipFile(dest_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(site_dir):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for fn in files:
                if fn.endswith(".pyc"):
                    continue
                full = Path(root) / fn
                rel = full.relative_to(site_dir)
                zf.write(full, str(rel))


def _categorize_cloned_site(site_id, info):
    """Classe automatiquement un site cloné dans une catégorie claire pour la boutique."""
    hay = " ".join([
        str(site_id or ""),
        str(info.get("title") or ""),
        str(info.get("domain") or ""),
        str(info.get("url") or ""),
    ]).lower()
    if any(k in hay for k in ("goutu", "restaurant", "bistro", "cafe", "food", "pizza", "sushi", "bakery", "kitchen", "sondaven", "hotel")):
        return "Restaurant"
    if any(k in hay for k in ("shop", "store", "boutique", "ecommerce", "sneaker", "nike", "fashion", "wear", "market")):
        return "Boutique"
    if any(k in hay for k in ("cartier", "lacoste", "landonorris", "pioneer", "cornrevolution", "igloo", "brand", "chanel", "dior", "apple")):
        return "Site de marque"
    if any(k in hay for k in ("lusion", "messenger", "resn", "threejs", "webgl", "3d", "punk", "tenyearsaway", "lisa", "unseen", "illoca", "experience", "immersi")):
        return "Site immersif"
    if any(k in hay for k in ("ai", "oryzo", "heronai", "monetize", "hydrowell", "edolus", "vectrfl", "saas", "software", "cloud", "tech", "data")):
        return "SaaS & Tech"
    if any(k in hay for k in ("folio", "portfolio", "architect", "design", "studio", "creative", "agency", "agence")):
        return "Portfolio"
    return "Site vitrine"


def _find_site_cover(site_dir):
    """Trouve la miniature d'un site cloné (cover.* à la racine ou _studio/thumbs/*.jpg)."""
    site_dir = Path(site_dir)
    for candidate in ("cover.jpg", "cover.png", "cover.webp"):
        p = site_dir / candidate
        if p.is_file():
            return p
    thumbs_dir = site_dir / "_studio" / "thumbs"
    if thumbs_dir.is_dir():
        for pref in ("index.jpg", "index.png", "home.jpg"):
            p = thumbs_dir / pref
            if p.is_file():
                return p
        for p in sorted(thumbs_dir.glob("*.jpg")):
            if p.is_file():
                return p
        for p in sorted(thumbs_dir.glob("*.png")):
            if p.is_file():
                return p
    return None


def _publish_single_clone(site_id, info, site_dir, title=None, tagline=None, description=None,
                          category=None, price_cents=2900, currency=None, demo_url=None, published=1,
                          build_zip=None):
    domain_or_id = (info.get("title") or info.get("domain") or site_id).strip()
    title = (title or domain_or_id)[:120]
    category = (category or _categorize_cloned_site(site_id, info)).strip()
    tagline = (tagline or f"Template {category.lower()} complet prêt à déployer ({info.get('url') or domain_or_id}).")[:180]
    description = (description or (
        f"Pack complet incluant tout le code source HTML, CSS, JavaScript et les médias de {title}.\n"
        f"Catégorie : {category}. Aperçu interactif disponible en ligne."
    )).strip()
    currency = (currency or currency_default()).lower()
    demo_url = (demo_url or f"/preview/{site_id}/").strip()
    now = int(time.time())

    with closing(_connect()) as conn, conn:
        existing = conn.execute(
            "SELECT * FROM products WHERE source_site_id = ?", (site_id,)
        ).fetchone()
        if existing:
            pid = existing["id"]
            slug = existing["slug"]
            conn.execute(
                "UPDATE products SET title = ?, category = ?, tagline = ?, description = ?,"
                " price_cents = ?, currency = ?, demo_url = ?, published = ?, updated_at = ?"
                " WHERE id = ?",
                (title, category, tagline, description, price_cents, currency,
                 demo_url, published, now, pid),
            )
        else:
            slug = _unique_slug(conn, title)
            cur = conn.execute(
                "INSERT INTO products (slug, title, category, tagline, description, price_cents,"
                " currency, demo_url, published, position, source_site_id, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
                (slug, title, category, tagline, description, price_cents, currency,
                 demo_url, published, site_id, now, now),
            )
            pid = cur.lastrowid

    files_dir = _files_dir() / str(pid)
    media_dir = _media_dir() / str(pid)
    files_dir.mkdir(parents=True, exist_ok=True)
    media_dir.mkdir(parents=True, exist_ok=True)

    if build_zip is None:
        build_zip = (get_settings().get("downloads_enabled") == "1")
    zip_name = f"{slug}.zip"
    zip_path = files_dir / zip_name
    if build_zip and not zip_path.exists():
        _package_cloned_site_zip(site_dir, zip_path)

    cover_name = ""
    src_cover = _find_site_cover(site_dir)
    if src_cover:
        cover_name = "cover" + src_cover.suffix.lower()
        shutil.copy2(src_cover, media_dir / cover_name)

    with closing(_connect()) as conn, conn:
        if cover_name:
            conn.execute(
                "UPDATE products SET file = ?, download_name = ?, cover = ? WHERE id = ?",
                (zip_name if zip_path.exists() else "", zip_name if zip_path.exists() else "", cover_name, pid),
            )
        elif zip_path.exists():
            conn.execute(
                "UPDATE products SET file = ?, download_name = ? WHERE id = ?",
                (zip_name, zip_name, pid),
            )
    return pid


def sync_all_cloned_sites_to_store(default_price_cents=2900):
    """Publie tous les sites clonés dans la boutique et synchronise leurs miniatures."""
    providers = current_app.config.get("STORE_PROVIDERS") or {}
    cloned_dir = providers.get("cloned_dir")
    get_sites = providers.get("get_sites")
    if not cloned_dir or not callable(get_sites):
        return 0
    manifest = get_sites() or {}
    base_cloned = Path(cloned_dir).resolve()
    count = 0
    for site_id, info in manifest.items():
        if not isinstance(info, dict):
            continue
        site_dir = (base_cloned / site_id).resolve()
        if base_cloned not in site_dir.parents or not site_dir.is_dir():
            continue
        has_html = (site_dir / "index.html").is_file() or next(site_dir.rglob("*.html"), None) is not None
        if not has_html:
            continue
        with closing(_connect()) as conn:
            exists = conn.execute(
                "SELECT id, cover FROM products WHERE source_site_id = ?", (site_id,)
            ).fetchone()
        if exists:
            if not exists["cover"]:
                src_cover = _find_site_cover(site_dir)
                if src_cover:
                    media_dir = _media_dir() / str(exists["id"])
                    media_dir.mkdir(parents=True, exist_ok=True)
                    cover_name = "cover" + src_cover.suffix.lower()
                    shutil.copy2(src_cover, media_dir / cover_name)
                    with closing(_connect()) as conn, conn:
                        conn.execute("UPDATE products SET cover = ? WHERE id = ?", (cover_name, exists["id"]))
            continue
        _publish_single_clone(site_id, info, site_dir, price_cents=default_price_cents)
        count += 1
    return count


@store_bp.route("/admin")
@admin_required
def admin():
    products = _admin_products()
    orders = _admin_orders()
    clients = _admin_clients()
    cloned_sites = _cloned_sites_for_admin(products)
    jobs = _jobs_for_admin()
    accounts = _admin_accounts(cloned_sites)
    settings = get_settings()
    stats = _admin_stats(products, orders, clients, cloned_sites, jobs)
    analytics = _admin_analytics(products, orders, clients)
    readiness, readiness_score = _readiness_checks(products, settings)
    from flask import session as _flask_session
    admin_name = _flask_session.get("user_name") or _flask_session.get("username") or _admin_user()
    admin_initials = "".join(p[0].upper() for p in str(admin_name).split()[:2]) or "AD"
    return render_template(
        "store_admin.html",
        products=products,
        orders=orders,
        clients=clients,
        accounts=accounts,
        cloned_sites=cloned_sites,
        jobs=jobs,
        stats=stats,
        analytics=analytics,
        admin_identity={"name": admin_name, "initials": admin_initials, "has_session": bool(_flask_session.get("user_id"))},
        readiness=readiness,
        readiness_score=readiness_score,
        settings=settings,
        stripe_ready=_stripe_ready(),
        currency=currency_default(),
        public_base=_public_base(),
        active_tab=request.args.get("tab") or "overview",
        ok=request.args.get("ok"),
        err=request.args.get("err"),
    )


def _form_values():
    return {
        "title": (request.form.get("title") or "").strip(),
        "slug": (request.form.get("slug") or "").strip(),
        "category": (request.form.get("category") or "Template").strip() or "Template",
        "tagline": (request.form.get("tagline") or "").strip(),
        "description": (request.form.get("description") or "").strip(),
        "price_cents": _parse_price(request.form.get("price")),
        "currency": (request.form.get("currency") or currency_default()).lower(),
        "demo_url": (request.form.get("demo_url") or "").strip(),
        "published": 1 if request.form.get("published") else 0,
        "position": request.form.get("position") or 0,
    }


def _apply_uploads(pid, values, remove_cover=False):
    files_dir = _files_dir() / str(pid)
    media_dir = _media_dir() / str(pid)
    files_dir.mkdir(parents=True, exist_ok=True)
    media_dir.mkdir(parents=True, exist_ok=True)

    cover = request.files.get("cover")
    if cover and cover.filename:
        if Path(cover.filename).suffix.lower() not in IMAGE_EXT:
            return "Format d'image non accepté (PNG, JPG, WEBP, GIF, AVIF)."
        saved = _save_upload(cover, media_dir)
        if saved:
            values["cover"] = saved[0]
    elif remove_cover:
        values["cover"] = ""

    deliverable = request.files.get("file")
    if deliverable and deliverable.filename:
        saved = _save_upload(deliverable, files_dir)
        if saved:
            values["file"] = saved[0]
            values["download_name"] = saved[1]
    return None


@store_bp.route("/admin/products", methods=["POST"])
@admin_required
def admin_create():
    _guard_post()
    values = _form_values()
    if not values["title"]:
        return redirect(url_for("store.admin", tab="products", err="Le titre est obligatoire."))
    if values["price_cents"] is None:
        return redirect(url_for("store.admin", tab="products", err="Prix invalide."))

    now = int(time.time())
    with closing(_connect()) as conn, conn:
        slug = _unique_slug(conn, values["slug"] or values["title"])
        cur = conn.execute(
            "INSERT INTO products (slug, title, category, tagline, description, price_cents, currency,"
            " demo_url, published, position, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (slug, values["title"], values["category"], values["tagline"], values["description"],
             values["price_cents"], values["currency"], values["demo_url"],
             values["published"], _parse_int(values["position"]), now, now),
        )
        pid = cur.lastrowid

    err = _apply_uploads(pid, values)
    if err:
        return redirect(url_for("store.admin_product_edit", pid=pid, err=err))
    with closing(_connect()) as conn, conn:
        conn.execute(
            "UPDATE products SET cover = ?, file = ?, download_name = ? WHERE id = ?",
            (values.get("cover", ""), values.get("file", ""),
             values.get("download_name", ""), pid),
        )
    return redirect(url_for("store.admin", tab="products", ok=f"« {values['title']} » créé."))


@store_bp.route("/admin/products/<int:pid>/toggle", methods=["POST"])
@admin_required
def admin_product_toggle(pid):
    _guard_post()
    product = get_product_by_id(pid)
    if not product:
        abort(404)
    new_state = 0 if product["published"] else 1
    with closing(_connect()) as conn, conn:
        conn.execute(
            "UPDATE products SET published = ?, updated_at = ? WHERE id = ?",
            (new_state, int(time.time()), pid),
        )
    label = "publié en boutique" if new_state else "passé en brouillon"
    return redirect(url_for("store.admin", tab="products", ok=f"« {product['title']} » {label}."))


@store_bp.route("/admin/publish-all-clones", methods=["POST"])
@admin_required
def admin_publish_all_clones():
    _guard_post()
    added = sync_all_cloned_sites_to_store()
    return redirect(
        url_for("store.admin", tab="products", ok=f"{added} nouveau(x) site(s) cloné(s) publié(s) dans la boutique.")
    )


@store_bp.route("/admin/from-clone/<site_id>", methods=["POST"])
@admin_required
def admin_from_clone(site_id):
    _guard_post()
    providers = current_app.config.get("STORE_PROVIDERS") or {}
    cloned_dir = providers.get("cloned_dir")
    get_sites = providers.get("get_sites")
    if not cloned_dir or not callable(get_sites):
        return redirect(url_for("store.admin", tab="sites", err="Catalogue des sites clonés indisponible."))

    manifest = get_sites() or {}
    info = manifest.get(site_id)
    if not info:
        return redirect(url_for("store.admin", tab="sites", err="Site cloné introuvable."))

    base_cloned = Path(cloned_dir).resolve()
    site_dir = (base_cloned / site_id).resolve()
    if base_cloned not in site_dir.parents or not site_dir.is_dir():
        return redirect(url_for("store.admin", tab="sites", err="Dossier du site introuvable."))

    title = (request.form.get("title") or info.get("domain") or site_id).strip()
    tagline = (request.form.get("tagline") or f"Template complet prêt à déployer ({info.get('domain') or site_id}).").strip()
    description = (request.form.get("description") or (
        f"Pack complet incluant tout le code source HTML, CSS, JavaScript et les médias de {title}.\n"
        f"Prêt à personnaliser dans le Studio ou à héberger immédiatement sur Netlify, Vercel ou ton propre serveur."
    )).strip()
    category = (request.form.get("category") or "Site complet").strip() or "Site complet"
    price_cents = _parse_price(request.form.get("price") or "29")
    if price_cents is None:
        return redirect(url_for("store.admin", tab="sites", err="Prix invalide."))
    currency = (request.form.get("currency") or currency_default()).lower()
    demo_url = (request.form.get("demo_url") or f"/preview/{site_id}/").strip()
    published = 1 if request.form.get("published", "1") in ("1", "on", "true", "yes") else 0
    now = int(time.time())

    with closing(_connect()) as conn, conn:
        existing = conn.execute(
            "SELECT * FROM products WHERE source_site_id = ?", (site_id,)
        ).fetchone()
        if existing:
            pid = existing["id"]
            slug = existing["slug"]
            conn.execute(
                "UPDATE products SET title = ?, category = ?, tagline = ?, description = ?,"
                " price_cents = ?, currency = ?, demo_url = ?, published = ?, updated_at = ?"
                " WHERE id = ?",
                (title, category, tagline, description, price_cents, currency,
                 demo_url, published, now, pid),
            )
        else:
            slug = _unique_slug(conn, title)
            cur = conn.execute(
                "INSERT INTO products (slug, title, category, tagline, description, price_cents,"
                " currency, demo_url, published, position, source_site_id, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
                (slug, title, category, tagline, description, price_cents, currency,
                 demo_url, published, site_id, now, now),
            )
            pid = cur.lastrowid

    # Package ZIP directly into product deliverable folder
    files_dir = _files_dir() / str(pid)
    media_dir = _media_dir() / str(pid)
    files_dir.mkdir(parents=True, exist_ok=True)
    media_dir.mkdir(parents=True, exist_ok=True)

    zip_name = f"{slug}.zip"
    zip_path = files_dir / zip_name
    _package_cloned_site_zip(site_dir, zip_path)

    cover_name = ""
    for candidate in ("cover.jpg", "cover.png", "cover.webp"):
        src_cover = site_dir / candidate
        if src_cover.is_file():
            shutil.copy2(src_cover, media_dir / candidate)
            cover_name = candidate
            break

    with closing(_connect()) as conn, conn:
        if cover_name:
            conn.execute(
                "UPDATE products SET file = ?, download_name = ?, cover = ? WHERE id = ?",
                (zip_name, zip_name, cover_name, pid),
            )
        else:
            conn.execute(
                "UPDATE products SET file = ?, download_name = ? WHERE id = ?",
                (zip_name, zip_name, pid),
            )

    return redirect(
        url_for("store.admin", tab="products", ok=f"« {title} » publié dans la boutique avec son archive ZIP.")
    )


@store_bp.route("/admin/products/<int:pid>/quick-edit", methods=["POST"])
@admin_required
def admin_product_quick_edit(pid):
    product = get_product_by_id(pid)
    if not product:
        abort(404)
    title = (request.form.get("title") or product["title"]).strip()[:120]
    category = (request.form.get("category") or product.get("category") or "Template").strip()[:60] or "Template"
    price_cents = _parse_price(request.form.get("price"))
    now = int(time.time())
    with closing(_connect()) as conn, conn:
        conn.execute(
            "UPDATE products SET title = ?, category = ?, price_cents = ?, updated_at = ? WHERE id = ?",
            (title, category, price_cents, now, pid),
        )
    cover = request.files.get("cover")
    if cover and cover.filename:
        ext = Path(cover.filename).suffix.lower()
        if ext in _IMAGE_EXTS:
            media_dir = _media_dir() / str(pid)
            media_dir.mkdir(parents=True, exist_ok=True)
            cover_name = "cover" + ext
            cover.save(media_dir / cover_name)
            with closing(_connect()) as conn, conn:
                conn.execute("UPDATE products SET cover = ?, updated_at = ? WHERE id = ?", (cover_name, now, pid))
    return redirect(url_for("store.admin", tab="products", ok=f"« {title} » mis à jour."))


@store_bp.route("/admin/products/<int:pid>/build-zip", methods=["POST"])
@admin_required
def admin_product_build_zip(pid):
    product = get_product_by_id(pid)
    if not product:
        abort(404)
    site_id = (product.get("source_site_id") or "").strip()
    providers = current_app.config.get("STORE_PROVIDERS") or {}
    cloned_dir = providers.get("cloned_dir")
    if not site_id or not cloned_dir:
        return redirect(url_for("store.admin", tab="products", err="Aucun site source associé à ce produit."))
    site_dir = (Path(cloned_dir) / site_id).resolve()
    if not site_dir.is_dir():
        return redirect(url_for("store.admin", tab="products", err="Dossier du site cloné introuvable."))
    files_dir = _files_dir() / str(pid)
    files_dir.mkdir(parents=True, exist_ok=True)
    zip_name = f"{product['slug']}.zip"
    zip_path = files_dir / zip_name
    _package_cloned_site_zip(site_dir, zip_path)
    with closing(_connect()) as conn, conn:
        conn.execute(
            "UPDATE products SET file = ?, download_name = ?, updated_at = ? WHERE id = ?",
            (zip_name, zip_name, int(time.time()), pid),
        )
    return redirect(url_for("store.admin", tab="products", ok=f"Archive ZIP générée pour « {product['title']} »."))


@store_bp.route("/admin/products/<int:pid>/edit")
@admin_required
def admin_product_edit(pid):
    product = get_product_by_id(pid)
    if not product:
        abort(404)
    return render_template(
        "store_admin_edit.html",
        product=product,
        currency=currency_default(),
        ok=request.args.get("ok"),
        err=request.args.get("err"),
    )


@store_bp.route("/admin/products/<int:pid>/edit", methods=["POST"])
@admin_required
def admin_product_update(pid):
    _guard_post()
    product = get_product_by_id(pid)
    if not product:
        abort(404)
    values = _form_values()
    if not values["title"]:
        return redirect(url_for("store.admin_product_edit", pid=pid, err="Le titre est obligatoire."))
    if values["price_cents"] is None:
        return redirect(url_for("store.admin_product_edit", pid=pid, err="Prix invalide."))

    with closing(_connect()) as conn, conn:
        slug = _unique_slug(conn, values["slug"] or product["slug"], exclude_id=pid)
        conn.execute(
            "UPDATE products SET slug = ?, title = ?, category = ?, tagline = ?, description = ?,"
            " price_cents = ?, currency = ?, demo_url = ?, published = ?, position = ?,"
            " updated_at = ? WHERE id = ?",
            (slug, values["title"], values["category"], values["tagline"], values["description"],
             values["price_cents"], values["currency"], values["demo_url"],
             values["published"], _parse_int(values["position"]), int(time.time()), pid),
        )

    err = _apply_uploads(pid, values, remove_cover=bool(request.form.get("remove_cover")))
    if err:
        return redirect(url_for("store.admin_product_edit", pid=pid, err=err))
    with closing(_connect()) as conn, conn:
        conn.execute(
            "UPDATE products SET cover = ?, file = ?, download_name = ? WHERE id = ?",
            (values.get("cover", product["cover"]), values.get("file", product["file"]),
             values.get("download_name", product["download_name"]), pid),
        )
    return redirect(url_for("store.admin", tab="products", ok="Produit mis à jour."))


@store_bp.route("/admin/products/<int:pid>/delete", methods=["POST"])
@admin_required
def admin_product_delete(pid):
    _guard_post()
    product = get_product_by_id(pid)
    if not product:
        abort(404)
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM products WHERE id = ?", (pid,))
    for folder in (_files_dir() / str(pid), _media_dir() / str(pid)):
        if folder.is_dir():
            for child in folder.iterdir():
                child.unlink(missing_ok=True)
            folder.rmdir()
    return redirect(url_for("store.admin", tab="products", ok="Produit supprimé."))


@store_bp.route("/admin/orders/create", methods=["POST"])
@admin_required
def admin_order_create():
    _guard_post()
    pid = _parse_int(request.form.get("product_id"))
    email = (request.form.get("email") or "").strip()
    mark_paid = request.form.get("mark_paid", "1") in ("1", "on", "true", "yes")
    product = get_product_by_id(pid)
    if not product:
        return redirect(url_for("store.admin", tab="orders", err="Choisis un produit valide."))
    if email and not EMAIL_RE.match(email):
        return redirect(url_for("store.admin", tab="orders", err="Adresse email invalide."))
    oid = _create_order(product, email)
    if mark_paid:
        fulfill_order(oid)
        msg = f"Commande #{oid} créée et lien de téléchargement généré."
    else:
        msg = f"Commande #{oid} créée en attente."
    return redirect(url_for("store.admin", tab="orders", ok=msg))


@store_bp.route("/admin/orders/<int:oid>/mark-paid", methods=["POST"])
@admin_required
def admin_mark_paid(oid):
    _guard_post()
    order = fulfill_order(oid)
    if not order:
        abort(404)
    return redirect(url_for("store.admin", tab="orders", ok="Commande marquée payée, lien de téléchargement créé."))


@store_bp.route("/admin/orders/<int:oid>/refresh", methods=["POST"])
@admin_required
def admin_order_refresh(oid):
    _guard_post()
    now = int(time.time())
    ttl = int(os.environ.get("STORE_LINK_TTL_DAYS", "7") or 7)
    with closing(_connect()) as conn, conn:
        row = conn.execute("SELECT * FROM orders WHERE id = ?", (oid,)).fetchone()
        if not row:
            abort(404)
        token = row["token"] or secrets.token_urlsafe(32)
        conn.execute(
            "UPDATE orders SET status = 'paid', token = ?, token_expires = ?, downloads = 0,"
            " paid_at = COALESCE(paid_at, ?) WHERE id = ?",
            (token, now + ttl * 86400, now, oid),
        )
    return redirect(url_for("store.admin", tab="orders", ok=f"Lien de la commande #{oid} prolongé (+{ttl}j, compteur remis à 0)."))


@store_bp.route("/admin/users/<uid>")
@admin_required
def admin_user_profile(uid):
    products = _admin_products()
    orders = _admin_orders()
    cloned_sites = _cloned_sites_for_admin(products)
    user_info = _admin_user_detail(uid, cloned_sites, orders)
    if not user_info:
        return redirect(url_for("store.admin", tab="clients", err="Client introuvable."))
    return render_template(
        "store_admin_user.html",
        user_info=user_info,
        settings=get_settings(),
        currency=currency_default(),
        ok=request.args.get("ok"),
        err=request.args.get("err"),
    )


@store_bp.route("/admin/users/<uid>/reset-password", methods=["POST"])
@admin_required
def admin_reset_user_password(uid):
    new_pw = (request.form.get("new_password") or "").strip()
    back = (
        url_for("store.admin_user_profile", uid=uid)
        if request.form.get("next") == "profile"
        else url_for("store.admin", tab="clients")
    )
    if len(new_pw) < 6:
        return redirect(back + ("&" if "?" in back else "?") + "err=Mot+de+passe+trop+court+(6+caract%C3%A8res+minimum).")
    try:
        from werkzeug.security import generate_password_hash
        from security.database import get_connection
        conn = get_connection()
        try:
            cur = conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE user_id = ?",
                (generate_password_hash(new_pw), uid),
            )
            conn.commit()
            if cur.rowcount == 0:
                return redirect(url_for("store.admin", tab="clients", err="Utilisateur introuvable."))
        finally:
            conn.close()
    except Exception as e:
        return redirect(back + ("&" if "?" in back else "?") + f"err={urllib.parse.quote(str(e))}")
    return redirect(back + ("&" if "?" in back else "?") + "ok=Mot+de+passe+utilisateur+r%C3%A9initialis%C3%A9.")


@store_bp.route("/admin/clients", methods=["POST"])
@admin_required
def admin_client_save():
    _guard_post()
    cid = _parse_int(request.form.get("id"))
    email = (request.form.get("email") or "").strip().lower()
    name = (request.form.get("name") or "").strip()
    company = (request.form.get("company") or "").strip()
    phone = (request.form.get("phone") or "").strip()
    status = (request.form.get("status") or "client").strip().lower()
    if status not in ("client", "vip", "prospect"):
        status = "client"
    notes = (request.form.get("notes") or "").strip()
    if not email or not EMAIL_RE.match(email):
        return redirect(url_for("store.admin", tab="clients", err="Adresse email client invalide."))

    now = int(time.time())
    with closing(_connect()) as conn, conn:
        if cid:
            conn.execute(
                "UPDATE clients SET email = ?, name = ?, company = ?, phone = ?,"
                " status = ?, notes = ?, updated_at = ? WHERE id = ?",
                (email, name, company, phone, status, notes, now, cid),
            )
            msg = "Fiche client mise à jour."
        else:
            conn.execute(
                "INSERT INTO clients (email, name, company, phone, status, notes, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(email) DO UPDATE SET name = excluded.name, company = excluded.company,"
                " phone = excluded.phone, status = excluded.status, notes = excluded.notes,"
                " updated_at = excluded.updated_at",
                (email, name, company, phone, status, notes, now, now),
            )
            msg = f"Client {email} enregistré."
    return redirect(url_for("store.admin", tab="clients", ok=msg))


@store_bp.route("/admin/clients/<int:cid>/delete", methods=["POST"])
@admin_required
def admin_client_delete(cid):
    _guard_post()
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM clients WHERE id = ?", (cid,))
    return redirect(url_for("store.admin", tab="clients", ok="Client supprimé."))


@store_bp.route("/admin/settings", methods=["POST"])
@admin_required
def admin_settings_save():
    _guard_post()
    theme = (request.form.get("theme") or "blue").strip().lower()
    if theme not in ("blue", "violet", "emerald", "amber"):
        theme = "blue"
    updates = {
        "brand_name": (request.form.get("brand_name") or DEFAULT_SETTINGS["brand_name"]).strip()[:80],
        "hero_badge": (request.form.get("hero_badge") or "").strip()[:120],
        "hero_title": (request.form.get("hero_title") or DEFAULT_SETTINGS["hero_title"]).strip()[:160],
        "hero_subtitle": (request.form.get("hero_subtitle") or "").strip()[:400],
        "announcement": (request.form.get("announcement") or "").strip()[:200],
        "theme": theme,
        "support_email": (request.form.get("support_email") or "").strip()[:120],
        "footer_text": (request.form.get("footer_text") or "").strip()[:220],
        "maintenance": "1" if request.form.get("maintenance") else "0",
        "downloads_enabled": "1" if request.form.get("downloads_enabled") else "0",
    }
    save_settings(updates)
    return redirect(url_for("store.admin", tab="settings", ok="Paramètres du site enregistrés."))


@store_bp.route("/admin/export/orders.csv")
@admin_required
def admin_export_orders():
    orders = _admin_orders(limit=5000)
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf, delimiter=";")
    w.writerow(["ID", "Date", "Produit", "Email", "Montant", "Devise", "Statut", "Téléchargements", "Lien"])
    for o in orders:
        link = download_url(o["token"]) if o.get("token") else ""
        w.writerow([
            o["id"],
            _datetimeformat(o.get("created_at")),
            o.get("product_title") or f"#{o.get('product_id')}",
            o.get("email") or "",
            f"{int(o.get('amount_cents') or 0) / 100:.2f}",
            (o.get("currency") or "eur").upper(),
            o.get("status") or "",
            o.get("downloads") or 0,
            link,
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="commandes-sitecloner.csv"'},
    )


@store_bp.route("/admin/export/clients.csv")
@admin_required
def admin_export_clients():
    clients = _admin_clients()
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf, delimiter=";")
    w.writerow(["ID", "Email", "Nom", "Entreprise", "Téléphone", "Statut", "Commandes payées", "Total dépensé", "Notes"])
    for c in clients:
        w.writerow([
            c["id"],
            c.get("email") or "",
            c.get("name") or "",
            c.get("company") or "",
            c.get("phone") or "",
            c.get("status") or "client",
            c.get("paid_orders") or 0,
            f"{int(c.get('total_cents') or 0) / 100:.2f}",
            (c.get("notes") or "").replace("\n", " "),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="clients-sitecloner.csv"'},
    )
