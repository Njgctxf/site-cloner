---
title: SiteCloner Studio
emoji: 🚀
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
---

# ⚡ SiteCloner — outil de web design

Clone un site pour en récupérer **les assets et le code propre**, puis range/explore les pages
dans le Studio ou ouvre le dossier dans ton IDE. Et si tu vends tes propres créations, une
petite boutique mono-vendeur est intégrée. Pas de CMS, pas de compte, pas de marketplace
multi-vendeurs : un outil local, mono-utilisateur.

## ✨ Le cœur

- **1-clic / 1 commande** : clone multi-pages, assets (images, vidéos, polices, `.glb`, `.gltf`, `.ktx2`, `.hdr`…).
- **Code propre** : retire les trackers (GTM/Analytics), convertit les chemins en relatif, rend le HTML/CSS lisible.
- **Studio** : toutes les pages en un coup d'œil, miniatures, design system (couleurs, typos, ombres),
  extraction d'une section en HTML/CSS autonome, export ZIP.
- **Inspecteur** : retouche légère des textes/images/vidéos/3D sans quitter le navigateur.
- **R.E.A.** : source maps, endpoints API, spec OpenAPI, blueprint — pour comprendre ce qu'on clone.
- **Aperçu live** : serveur local par site, allocation de port automatique.

## 🛍️ Boutique mono-vendeur (`/shop`)

Tu vends **tes propres produits** (logiciels, templates, packs) depuis la même app :

- catalogue public, fiche produit, cover et fichier à livrer ;
- produits gratuits ou payants via **Stripe Checkout** ;
- téléchargement par lien signé (7 jours, 10 téléchargements par défaut) ;
- reçu email facultatif via SMTP ;
- espace vendeur `/shop/admin` protégé par mot de passe (HTTP Basic), avec gestion des
  produits et des commandes (dont « marquer payée » pour les ventes hors ligne).

Configuration dans `.env` (voir `.env.example`) : `STRIPE_SECRET_KEY`,
`STRIPE_WEBHOOK_SECRET`, `STORE_ADMIN_PASSWORD`. Le webhook Stripe à déclarer est
`https://ton-domaine/shop/webhook` (événement `checkout.session.completed`).

Sans clé Stripe, la boutique reste en vitrine : les produits gratuits fonctionnent, les
produits payants affichent « paiement bientôt disponible ».

## 🚀 Démarrage

```bash
pip install -r requirements.txt
python app.py
```

Ou double-clique `start.bat` sous Windows.
Ouvre `http://localhost:5050`, colle une URL, puis :

- **Ouvrir le Studio** pour ranger/voir les pages et exporter ;
- **Éditer** pour l'inspecteur visuel ;
- **Export ZIP** pour récupérer le dossier et continuer dans ton IDE.

## 🧪 Tests

```bash
python -m unittest discover -p "test_*.py"
```

`legacy_tests/` contient les tests des anciens modules (comptes, marketplace, console sécurité),
retirés du cœur. Voir `legacy_tests/README.md`.

## 🗂️ Ce qui n'est plus branché

`accounts.py`, `shop.py`, `admin.py`, `security/`, `bridge_inojim.py` et `mcp_server.py` restent
sur le disque pour référence, mais ne sont plus importés par `app.py`. Les routes `/account`,
`/admin` et `/__sc/security/` n'existent plus. La boutique `/shop` est désormais servie par
`store.py` (mono-vendeur), pas par l'ancienne marketplace `shop.py`.

## ⚖️ Usage

Ne clone que des sites dont tu as les droits (le tien, une refonte, une veille) : les assets et
le code récupérés restent soumis au droit d'auteur de leur propriétaire.
