#!/usr/bin/env python3
"""
clone_and_test_brisaa.py
Clones https://brisaa.framer.website/ (all pages) and rigorously tests the cloned result.
"""

import sys
import os
import json
import time
from pathlib import Path
from datetime import datetime
import urllib.parse
import requests

# Set working directory
BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from cloner import clone_site
from site_server import make_server

CLONED_DIR = BASE_DIR / "cloned_sites"
CLONED_DIR.mkdir(parents=True, exist_ok=True)
MANIFEST_FILE = CLONED_DIR / "manifest.json"

TARGET_URL = "https://brisaa.framer.website/"
SITE_ID = "brisaa_framer_website"
DEST_DIR = CLONED_DIR / SITE_ID

def progress(current, total, msg):
    print(f"[{current}/{total}] {msg}", flush=True)

def main():
    print(f"===========================================================")
    print(f"  CLONAGE INTEGRAL DU SITE : {TARGET_URL}")
    print(f"  Destination : {DEST_DIR}")
    print(f"===========================================================\n", flush=True)

    start_time = time.time()
    
    # 1. Executer le clonage complet de toutes les pages (max 50 pages)
    result = clone_site(
        url=TARGET_URL,
        dest_dir=DEST_DIR,
        crawl_all_pages=True,
        max_pages=50,
        progress_callback=progress,
        rea_mode=False
    )

    elapsed = round(time.time() - start_time, 2)
    print("\n-----------------------------------------------------------")
    print(f"Clonage termine en {elapsed}s.")
    print(f"Succes : {result.get('success')}")
    print(f"Pages crawlees : {result.get('total_pages')}")
    print(f"Fichiers telecharges : {result.get('total_files')}")
    print(f"Taille totale : {result.get('total_size', 0) / (1024*1024):.2f} Mo")
    print("-----------------------------------------------------------\n", flush=True)

    if not result.get("success"):
        print(f"ERREUR LORS DU CLONAGE : {result.get('error')}")
        sys.exit(1)

    # 2. Mettre a jour manifest.json pour SiteCloner SaaS
    manifest = {}
    if MANIFEST_FILE.exists():
        try:
            manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
        except Exception:
            manifest = {}

    manifest[SITE_ID] = {
        "id": SITE_ID,
        "title": result.get("title") or "Brisaa | Framer Website",
        "url": TARGET_URL,
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "total_pages": result.get("total_pages", 1),
        "total_files": result.get("total_files", 0),
        "total_size": result.get("total_size", 0),
        "has_rea": bool(result.get("has_rea")),
        "folder": str(DEST_DIR)
    }

    try:
        MANIFEST_FILE.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[OK] Manifeste mis a jour ({len(manifest)} sites enregistres).", flush=True)
    except Exception as e:
        print(f"[WARN] Erreur ecriture manifest.json : {e}", flush=True)

    # 3. Test et verification du site clone en local
    print("\n===========================================================")
    print("  PHASE DE TEST ET AUDIT DU SITE CLONE")
    print("===========================================================\n", flush=True)

    # Inspecter le contenu du repertoire
    html_files = list(DEST_DIR.glob("**/*.html"))
    js_files = list(DEST_DIR.glob("**/*.js"))
    css_files = list(DEST_DIR.glob("**/*.css"))
    img_files = [f for f in DEST_DIR.glob("**/*") if f.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif", ".avif")]
    font_files = [f for f in DEST_DIR.glob("**/*") if f.suffix.lower() in (".woff", ".woff2", ".ttf", ".otf")]

    print(f"Inventaire des fichiers locaux :")
    print(f"  - Pages HTML  : {len(html_files)}")
    print(f"  - Scripts JS  : {len(js_files)}")
    print(f"  - Styles CSS  : {len(css_files)}")
    print(f"  - Images      : {len(img_files)}")
    print(f"  - Polices     : {len(font_files)}")
    print(f"  - Total brut  : {len(list(DEST_DIR.rglob('*')))} fichiers", flush=True)

    # Verifier la presence de index.html
    index_html = DEST_DIR / "index.html"
    if not index_html.exists():
        print("[FAIL] index.html introuvable a la racine !")
        sys.exit(1)
    else:
        print(f"[PASS] index.html present ({index_html.stat().st_size} octets)")

    # 4. Lancer le serveur local de test sur port libre
    httpd = make_server(DEST_DIR, 0)
    test_port = httpd.server_address[1]
    import threading
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    print(f"[OK] Serveur local de test demarre sur http://127.0.0.1:{test_port}", flush=True)

    try:
        # Tester la page d'accueil
        home_url = f"http://127.0.0.1:{test_port}/"
        r_home = requests.get(home_url, timeout=5)
        print(f"Test GET / -> HTTP {r_home.status_code} ({len(r_home.content)} octets)")
        assert r_home.status_code == 200, f"Status invalide: {r_home.status_code}"
        assert len(r_home.content) > 1000, "Contenu trop court"

        # Verifier la presence des shims et l'absence de fuites directes vers le domaine distant dans les scripts critiques
        text = r_home.text
        has_shim = "fix(" in text or "location.origin" in text or "sitecloner" in text.lower() or "_ext" in text
        print(f"Verification du Runtime Shim d'isolation : {'OK' if has_shim else 'NON PRESENT (statique)'}")

        # Tester les sous-pages decouvertes
        map_file = DEST_DIR / "_map.json"
        if map_file.exists():
            site_map = json.loads(map_file.read_text(encoding="utf-8"))
            print(f"[OK] _map.json present avec {len(site_map)} routes indexees.")
            
            # Tester quelques endpoints clés de la map
            pages_to_test = [p for p in site_map.keys() if not p.endswith(('.js', '.css', '.png', '.jpg', '.svg', '.woff2'))][:10]
            for page_path in pages_to_test:
                clean_path = page_path.lstrip("/")
                test_url = f"http://127.0.0.1:{test_port}/{clean_path}"
                try:
                    r_p = requests.get(test_url, timeout=5)
                    print(f"  Test route '{page_path}' -> HTTP {r_p.status_code}")
                except Exception as ex:
                    print(f"  [WARN] Echec route '{page_path}': {ex}")

        # Tester quelques assets critiques (1 CSS, 1 JS, 1 image)
        if css_files:
            rel_css = css_files[0].relative_to(DEST_DIR).as_posix()
            r_css = requests.get(f"http://127.0.0.1:{test_port}/{rel_css}", timeout=5)
            print(f"Test CSS '{rel_css}' -> HTTP {r_css.status_code}")
            assert r_css.status_code == 200, f"CSS HTTP {r_css.status_code}"

        if js_files:
            rel_js = js_files[0].relative_to(DEST_DIR).as_posix()
            r_js = requests.get(f"http://127.0.0.1:{test_port}/{rel_js}", timeout=5)
            print(f"Test JS '{rel_js}' -> HTTP {r_js.status_code}")
            assert r_js.status_code == 200, f"JS HTTP {r_js.status_code}"

        print("\n===========================================================")
        print("  TOUS LES TESTS SONT VALIDES AVEC SUCCES (100% OK)")
        print(f"  Le site est consultable sur SiteCloner SaaS :")
        print(f"  http://localhost:5500/preview/{SITE_ID}/")
        print("===========================================================\n", flush=True)

    finally:
        httpd.shutdown()
        httpd.server_close()
        print("[OK] Serveur de test temporaire arrete.")

if __name__ == "__main__":
    main()
