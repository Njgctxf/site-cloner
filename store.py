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

import hmac
import ipaddress
import os
import re
import secrets
import smtplib
import sqlite3
import time
import unicodedata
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
            """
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
    }


def init_store(app, data_dir=None):
    """Monte la boutique sur `app`. `data_dir` force le stockage (tests)."""
    base = Path(data_dir) if data_dir else Path(
        os.environ.get("STORE_DATA_DIR") or (Path(app.root_path) / "data" / "store")
    )
    app.config["STORE_DIR"] = base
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
        or ""
    ).strip()


def _admin_user():
    return (os.environ.get("STORE_ADMIN_USER") or os.environ.get("ADMIN_USER") or "admin").strip()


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
    with closing(_connect()) as conn, conn:
        cur = conn.execute(
            "INSERT INTO orders (product_id, email, amount_cents, currency, status, created_at)"
            " VALUES (?, ?, ?, ?, 'pending', ?)",
            (product["id"], (email or "").strip(), product["price_cents"],
             product["currency"], now),
        )
        return cur.lastrowid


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
    products = list_products()
    return render_template(
        "store_index.html", products=products, admin=_is_admin_request()
    )


@store_bp.route("/p/<slug>")
def product_page(slug):
    product = get_product(slug, include_hidden=_is_admin_request())
    if not product:
        abort(404)
    return render_template(
        "store_product.html",
        product=product,
        stripe_ready=_stripe_ready(),
        admin=_is_admin_request(),
    )


@store_bp.route("/p/<slug>/free", methods=["POST"])
def free_download(slug):
    _guard_post()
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


def _admin_orders(limit=100):
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT o.*, p.title AS product_title, p.slug AS product_slug FROM orders o"
            " LEFT JOIN products p ON p.id = o.product_id"
            " ORDER BY o.created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


@store_bp.route("/admin")
@admin_required
def admin():
    return render_template(
        "store_admin.html",
        products=_admin_products(),
        orders=_admin_orders(),
        stripe_ready=_stripe_ready(),
        currency=currency_default(),
        ok=request.args.get("ok"),
        err=request.args.get("err"),
    )


def _form_values():
    return {
        "title": (request.form.get("title") or "").strip(),
        "slug": (request.form.get("slug") or "").strip(),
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
        return redirect(url_for("store.admin", err="Le titre est obligatoire."))
    if values["price_cents"] is None:
        return redirect(url_for("store.admin", err="Prix invalide."))

    now = int(time.time())
    with closing(_connect()) as conn, conn:
        slug = _unique_slug(conn, values["slug"] or values["title"])
        cur = conn.execute(
            "INSERT INTO products (slug, title, tagline, description, price_cents, currency,"
            " demo_url, published, position, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (slug, values["title"], values["tagline"], values["description"],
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
    return redirect(url_for("store.admin", ok=f"« {values['title']} » créé."))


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
            "UPDATE products SET slug = ?, title = ?, tagline = ?, description = ?,"
            " price_cents = ?, currency = ?, demo_url = ?, published = ?, position = ?,"
            " updated_at = ? WHERE id = ?",
            (slug, values["title"], values["tagline"], values["description"],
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
    return redirect(url_for("store.admin", ok="Produit mis à jour."))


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
    return redirect(url_for("store.admin", ok="Produit supprimé."))


@store_bp.route("/admin/orders/<int:oid>/mark-paid", methods=["POST"])
@admin_required
def admin_mark_paid(oid):
    _guard_post()
    order = fulfill_order(oid)
    if not order:
        abort(404)
    return redirect(url_for("store.admin", ok="Commande marquée payée, lien de téléchargement créé."))
