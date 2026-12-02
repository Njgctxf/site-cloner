#!/usr/bin/env python3
"""Tests de la boutique mono-vendeur (catalogue, gratuit, payant, admin, webhook)."""

import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from flask import Flask

import store


class StoreTests(unittest.TestCase):
    def setUp(self):
        self._env = {k: os.environ.get(k) for k in (
            "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "STORE_ADMIN_PASSWORD",
            "STORE_ADMIN_USER", "STORE_MAX_DOWNLOADS", "STORE_LINK_TTL_DAYS",
        )}
        for key in ("STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "STORE_ADMIN_PASSWORD"):
            os.environ.pop(key, None)

        self.tmp = Path(tempfile.mkdtemp(prefix="store_test_"))
        self.app = Flask(
            __name__,
            template_folder="templates",
            static_folder="static",
            static_url_path="/__sc/static",
        )
        self.app.config["TESTING"] = True
        store.init_store(self.app, data_dir=self.tmp)
        self.client = self.app.test_client()

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- helpers ---------------------------------------------------------
    def _create(self, title="Pack Test", price="0", slug=None, published="1",
                file_name="pack.zip", file_bytes=b"hello world", headers=None):
        data = {
            "title": title,
            "tagline": "Une accroche",
            "description": "Contenu du pack.",
            "price": price,
            "currency": "eur",
            "position": "0",
        }
        if published is not None:
            data["published"] = published
        if slug:
            data["slug"] = slug
        if file_bytes is not None:
            data["file"] = (io.BytesIO(file_bytes), file_name)
        data["cover"] = (io.BytesIO(b"\x89PNG\r\n\x1a\nfake"), "cover.png")
        return self.client.post(
            "/shop/admin/products", data=data, content_type="multipart/form-data",
            headers=headers or {},
        )

    def _product(self, slug):
        with self.app.app_context():
            return store.get_product(slug, include_hidden=True)

    # -- tests -----------------------------------------------------------
    def test_admin_create_and_public_catalogue(self):
        res = self._create(title="Pack Test", slug="pack-test")
        self.assertEqual(res.status_code, 302)
        product = self._product("pack-test")
        self.assertIsNotNone(product)
        self.assertEqual(product["price_cents"], 0)
        self.assertEqual(product["download_name"], "pack.zip")

        page = self.client.get("/shop/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Pack Test", page.data)

        detail = self.client.get("/shop/p/pack-test")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Une accroche", detail.data)

    def test_free_product_download_flow(self):
        self._create(slug="gratuit", file_bytes=b"free-bytes")
        res = self.client.post("/shop/p/gratuit/free")
        self.assertEqual(res.status_code, 302)
        self.assertIn("/shop/download/", res.headers["Location"])

        dl = self.client.get(res.headers["Location"])
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.data, b"free-bytes")
        self.assertIn("attachment", dl.headers["Content-Disposition"])
        self.assertIn("pack.zip", dl.headers["Content-Disposition"])

        # Le même lien reste utilisable dans la limite configurée.
        again = self.client.get(res.headers["Location"])
        self.assertEqual(again.status_code, 200)

    def test_download_limit_is_enforced(self):
        os.environ["STORE_MAX_DOWNLOADS"] = "1"
        self._create(slug="limite")
        res = self.client.post("/shop/p/limite/free")
        url = res.headers["Location"]
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(self.client.get(url).status_code, 410)

    def test_paid_product_without_stripe_is_unavailable(self):
        self._create(title="Produit payant", slug="payant", price="19,99")
        product = self._product("payant")
        self.assertEqual(product["price_cents"], 1999)

        res = self.client.post("/shop/p/payant/buy", data={"email": "buyer@example.com"})
        self.assertEqual(res.status_code, 503)
        self.assertIn(b"pas encore activ", res.data)

        bad = self.client.post("/shop/p/payant/buy", data={"email": "not-an-email"})
        self.assertEqual(bad.status_code, 400)

    def test_admin_requires_password_when_configured(self):
        os.environ["STORE_ADMIN_PASSWORD"] = "s3cret"
        self.assertEqual(self.client.get("/shop/admin").status_code, 401)

        auth = {"Authorization": "Basic YWRtaW46czNjcmV0"}  # admin:s3cret
        self.assertEqual(self.client.get("/shop/admin", headers=auth).status_code, 200)

        visible = self._create(slug="visible", headers=auth)
        self.assertEqual(visible.status_code, 302)
        hid = self._create(title="Brouillon", slug="brouillon", published=None, headers=auth)
        self.assertEqual(hid.status_code, 302)
        self.assertEqual(self.client.get("/shop/p/brouillon").status_code, 404)
        self.assertEqual(
            self.client.get("/shop/p/brouillon", headers=auth).status_code, 200
        )

    def test_offline_payment_creates_download_link(self):
        self._create(title="Vente privée", slug="vente", price="40", file_bytes=b"paid-bytes")
        with self.app.app_context():
            product = store.get_product("vente", include_hidden=True)
            order_id = store._create_order(product, "client@example.com")

        res = self.client.post(f"/shop/admin/orders/{order_id}/mark-paid")
        self.assertEqual(res.status_code, 302)

        token = None
        with self.app.app_context():
            from contextlib import closing
            with closing(store._connect()) as conn:
                row = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
                token = row["token"]
        self.assertTrue(token)

        dl = self.client.get(f"/shop/download/{token}")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.data, b"paid-bytes")

    def test_webhook_requires_secret_and_signature(self):
        self.assertEqual(self.client.post("/shop/webhook", data=b"{}").status_code, 503)

        os.environ["STRIPE_SECRET_KEY"] = "sk_test_dummy"
        os.environ["STRIPE_WEBHOOK_SECRET"] = "whsec_dummy"
        res = self.client.post(
            "/shop/webhook", data=b"{}", headers={"Stripe-Signature": "t=1,v1=deadbeef"}
        )
        self.assertEqual(res.status_code, 400)

    def test_unknown_token_is_404(self):
        self.assertEqual(self.client.get("/shop/download/inconnu").status_code, 404)

    def test_admin_without_password_is_local_only(self):
        lan = self.app.test_client()
        self.assertEqual(
            lan.get("/shop/admin", environ_base={"REMOTE_ADDR": "192.168.1.20"}).status_code,
            200,
        )
        public = self.app.test_client()
        self.assertEqual(
            public.get("/shop/admin", environ_base={"REMOTE_ADDR": "8.8.8.8"}).status_code,
            403,
        )


if __name__ == "__main__":
    unittest.main()
