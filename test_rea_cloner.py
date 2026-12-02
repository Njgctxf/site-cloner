#!/usr/bin/env python3
"""Tests for R.E.A. (Reverse Engineer Anything) engine and local mocks."""

import base64
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

os.environ.setdefault("SENTINEL_DATA_DIR", str(Path(__file__).resolve().parent / "data"))

import app as sc_app
from rea_engine import analyze_site_rea, build_rea_bundle_zip, read_rea_source_file
from site_server import resolve, resolve_post


class TestReaClonerIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp_root = Path(tempfile.mkdtemp(prefix="test_rea_"))
        self.site_id = f"demo_rea_{os.getpid()}"
        self.site_dir = sc_app.CLONED_DIR / self.site_id
        self.site_dir.mkdir(parents=True, exist_ok=True)
        self._build_sample_clone(self.site_dir)

        sc_app.app.testing = True
        self.client = sc_app.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp_root, ignore_errors=True)
        shutil.rmtree(self.site_dir, ignore_errors=True)

    def _build_sample_clone(self, root: Path):
        (root / "_post").mkdir(parents=True, exist_ok=True)
        (root / "assets").mkdir(parents=True, exist_ok=True)

        # Sample HTML referencing React/Next + Tailwind signatures
        (root / "index.html").write_text(
            '<!doctype html><html><head><script src="/assets/app.js"></script></head>'
            '<body><div id="__next"><script id="__NEXT_DATA__" type="application/json">{}</script></div></body></html>',
            encoding="utf-8",
        )

        # Inline SourceMap v3 with intentional path traversal attempt to verify sanitization
        sm_inline = {
            "version": 3,
            "sources": ["webpack:///../../src/components/HeroCard.tsx", "src/utils/format.ts"],
            "sourcesContent": [
                "export function HeroCard() { return <h1>Hello R.E.A.</h1>; }\n",
                "export const fmt = (n: number) => `${n} EUR`;\n",
            ],
            "mappings": "",
        }
        sm_b64 = base64.b64encode(json.dumps(sm_inline).encode("utf-8")).decode("ascii")
        (root / "assets" / "app.js").write_text(
            "console.log('react-dom __reactFiber --tw-bg');\n"
            "fetch('/api/v1/products');\n"
            f"//# sourceMappingURL=data:application/json;charset=utf-8;base64,{sm_b64}\n",
            encoding="utf-8",
        )

        # Captured API POST + GET JSON payloads
        (root / "_post" / "search.json").write_text(
            json.dumps({"items": [{"id": 1, "name": "Sentinel Pro", "price": 29}], "total": 1}),
            encoding="utf-8",
        )
        (root / "api_products.json").write_text(
            json.dumps({"products": [{"sku": "SKU-1", "active": True}]}),
            encoding="utf-8",
        )

        map_data = {
            "/": {"f": "index.html", "t": "text/html"},
            "/assets/app.js": {"f": "assets/app.js", "t": "application/javascript"},
            "/api/v1/products": {"f": "api_products.json", "t": "application/json"},
            "POST /api/v1/search#abc": {"f": "_post/search.json", "t": "application/json"},
            "POST /api/v1/search": {"f": "_post/search.json", "t": "application/json"},
        }
        (root / "_map.json").write_text(json.dumps(map_data), encoding="utf-8")
        (root / "_clone-report.txt").write_text("Source : https://example.com/\nPages : 1\n", encoding="utf-8")

    def test_rea_engine_extracts_sourcemaps_openapi_and_mocks(self):
        trace = {
            "cdp_requests": [
                {"url": "https://example.com/api/v1/search", "method": "POST", "status": 200, "mime_type": "application/json"},
                {"url": "https://example.com/api/v1/products", "method": "GET", "status": 200, "mime_type": "application/json"},
            ],
            "localStorage": {"theme": "dark"},
            "websockets": ["wss://example.com/ws"],
            "runtime_flags": {"hasNextData": True, "hasReactHook": True},
        }
        rep = analyze_site_rea(self.site_dir, origin_url="https://example.com/", runtime_trace=trace)
        self.assertTrue(rep["available"])
        self.assertEqual(rep["sourcemaps"]["sourcemaps_count"], 1)
        self.assertGreaterEqual(rep["sourcemaps"]["app_files_count"], 2)

        # Path traversal sanitized: HeroCard.tsx lives strictly inside _rea/sources/
        hero = read_rea_source_file(self.site_dir, "src/components/HeroCard.tsx")
        self.assertIn("HeroCard", hero)
        self.assertIsNone(read_rea_source_file(self.site_dir, "../rea-report.json"))

        # Tech stack detection
        names = {t["name"] for t in rep["tech_stack"]}
        self.assertIn("Next.js", names)
        self.assertIn("React", names)

        # OpenAPI 3.0 & Smart Mock resolution in site_server
        openapi = json.loads((self.site_dir / "_rea" / "openapi.json").read_text(encoding="utf-8"))
        self.assertEqual(openapi["openapi"], "3.0.3")
        self.assertIn("/api/v1/search", openapi["paths"])

        # Remove POST key from _map.json temporarily to test _rea/api-mocks.json fallback in site_server
        mp = json.loads((self.site_dir / "_map.json").read_text(encoding="utf-8"))
        mp.pop("POST /api/v1/search", None)
        mp.pop("POST /api/v1/search#abc", None)
        (self.site_dir / "_map.json").write_text(json.dumps(mp), encoding="utf-8")
        mocked = resolve_post(self.site_dir, "/api/v1/search", b"{}")
        self.assertIsNotNone(mocked)
        self.assertEqual(mocked[0], "file")

        # Bundle ZIP packaging
        zbuf = build_rea_bundle_zip(self.site_dir)
        with zipfile.ZipFile(zbuf) as zf:
            names_in_zip = set(zf.namelist())
            self.assertIn("openapi.json", names_in_zip)
            self.assertIn("CLEAN-ROOM-BLUEPRINT.md", names_in_zip)
            self.assertIn("sources/src/components/HeroCard.tsx", names_in_zip)

if __name__ == "__main__":
    unittest.main()
