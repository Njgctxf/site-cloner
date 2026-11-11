# Roadmap SiteCloner SaaS

## Vision — un studio pour codeurs et vibe codeurs

Cloner un site sert de point de départ : on explore ses pages, on récupère des pages ou des sections, on extrait
son design system, puis on transforme le tout en **son propre** site. Le cloneur est un outil d'inspiration et
d'analyse, pas de copie à revendre : on ne vend sur la plateforme que des créations originales.

### Studio (en cours)
- [x] Miniatures de toutes les pages clonées
- [x] Tableau visuel des pages façon Framer (déplacement, zoom, sélection)
- [x] Export des pages choisies en archive autonome
- [x] Extraction du design system (couleurs, typographies, tailles, rayons, ombres) en tokens CSS / Tailwind / JSON
- [x] Détection des sections d'une page (en-tête, hero, grilles, pied de page) et export d'une section
- [x] Export en code propre d'une page ou d'une section : HTML indenté, CSS réduit aux règles utilisées, composant React (JSX), tokens Tailwind
- [ ] Code propre : conversion des styles en classes utilitaires Tailwind, projet Next.js prêt à lancer, découpage en composants
- [x] Inspecteur de composants : arbre de la page (en-tête, hero, sections, titres, textes, images, vidéos, 3D, liens,
      boutons, formulaires), sélection dans l'arbre ou dans la page, modification en direct (textes, liens, images, vidéos,
      intégrations), masquer / dupliquer, remplacement d'un modèle 3D ou d'un élément 3D, enregistrement avec historique
- [ ] Inspecteur : couleurs et typographies par élément, déplacement de blocs, bibliothèque de sections à insérer
- [x] Module Sécurité (CyberLab, `/__sc/security`) : dashboard SOC, scanner défensif (en-têtes HTTP, cookies, fichiers
      sensibles) limité aux hôtes autorisés, simulations OWASP avec remédiation, cours, rapports PDF, bouton
      « Audit de sécurité » sur chaque clone
- [ ] Personnalisation par IA (textes, palette, images) pour transformer la base en création
- [ ] Éditeur visuel et code (voir V3)
- [ ] Déploiement en un clic (Hostinger, Vercel, Netlify, sous-domaine de la plateforme)
- [ ] Historique des versions et retour en arrière

### Communauté et marketplace (quand il y aura des utilisateurs)
- [ ] Templates et composants originaux à vendre, licences claires (perso, commerciale, revente interdite)
- [ ] Profils créateurs, portfolio, avis
- [ ] Vente de compétences (adaptation de template, création de site sur devis)
- [ ] Paiements Stripe Connect avec commission de la plateforme
- [ ] Détection de plagiat des templates mis en vente (comparaison avec des sites existants)
- [ ] Conditions d'utilisation et procédure de retrait des contenus signalés

### Modèle économique
- Gratuit (quelques clonages, consultation), Pro (export du code, IA, déploiement), Équipe, commission marketplace

## V2 — à faire maintenant

### Demandes du propriétaire
- [x] **Tableau de bord admin** (`/admin`) : connexion, vue d'ensemble, sites clonés, jobs, changement de mot de passe
- [ ] Admin : utilisateurs, projets en vente, commandes, paramètres (viendront avec la boutique et les comptes)
- [x] **Boutique de projets** (`/shop/`) : ajouter ses propres projets (applications, sites, etc.) et les vendre directement sur le site
  - [x] Fiche projet : titre, description, couverture, prix, fichier livrable, démo en ligne
  - [x] Gestion depuis l'admin : créer, modifier, publier/dépublier, supprimer
  - [x] Page publique : catalogue + page détail + achat sans compte
  - [x] Paiement Stripe Checkout + lien de téléchargement sécurisé (7 jours, 5 téléchargements)
  - [x] Suivi des commandes et du chiffre d'affaires dans l'admin
  - [x] Marketplace : designs, templates, prompts, skills, logiciels, assets 3D ; produits gratuits ou payants,
        plusieurs images et vidéos, aperçu texte copiable, tags, mise en avant, recherche, filtres, favoris, aperçu rapide, démo
  - [x] Admin : vue d'ensemble (sites, pages, ventes, vues, téléchargements), éditeur de produit avec médias (glisser-déposer, ordre)
  - [x] Design system animé commun (cloneur, Studio, inspecteur, marketplace, admin) et miniatures des sites
  - [ ] Tester un vrai paiement Stripe (mode test) une fois les clés configurées
  - [ ] Configurer l'envoi d'e-mails (SMTP) pour envoyer le lien à l'acheteur

### Fiabilité du clonage
- [x] Profiler et accélérer le clonage : 74 s → ~9,5 s pour example.com (−40 %), 471 s → 234 s sur vercel.com
      (−50 %). `deep_scan` : 240 s → 36 s (−85 %), récupération des assets manquants : 102 s → 8 s (−86 %)
- [ ] Anti-bot : aligner Playwright sur `curl_cffi` (`impersonate="chrome124"`) + repli sur 403 / défi Cloudflare
- [ ] Sites de référence + `verify_clone.py` comme test de non-régression

### Produit SaaS
- [ ] Comptes utilisateurs + quotas de clones
- [x] Jobs persistants (SQLite, `jobstore.py`) : survivent au redémarrage, lisibles par tous les workers,
      un job abandonné est marqué `interrupted` au lieu de rester « running ». Reste : worker de file séparé
      (les clones tournent encore dans un thread du process web)
- [x] Sortir `cloned_sites/` et `projets/` de git (`git status` propre, 121 fichiers source suivis) ;
      reste le stockage objet en production

### Export et qualité
- [ ] Déploiement en un clic (Netlify, Vercel, Hostinger) en plus du ZIP
- [ ] Rapport de fidélité clone/original
- [ ] Découper `cloner.py` en modules, ajouter des tests, mettre le README à jour

## Sentinel — autorisation par mandat

Modèle retenu : une action offensive n'existe que si une autorisation écrite la couvre **avant**
exécution ; la surveillance sert de preuve, pas de garde-fou.

- [x] Mandats (`security/sentinel/mandates.py`) : client, référence de contrat, périmètre
      domaine/CIDR, fenêtre de validité, classification `audit`/`pentest`, approbateur, révocation
- [x] Refus en amont dans le Gardien : `validate_target(require_mandate=True)`,
      `validate_offensive_action()`, et catégories Kali `exploit`/`post_exploit`/`credential`
- [x] Arsenal élargi mais conditionné : `searchsploit` (catégorie exploit), options
      `pentest_only_flags` (nmap `--script=exploit*`, sqlmap `--dump`/`--file-read`/`--os-shell`,
      nikto `-evasion`, gobuster `--wildcard`, dnsrecon `axfr`) — interdites sans mandat pentest
- [x] Journal inaltérable : chaîne de hachage, `verify_journal()` localise la ligne falsifiée
- [x] API admin : création, liste, révocation, journal + intégrité
- [x] Tests de non-contournement : aucune variable d'environnement ne désactive le contrôle, un
      mandat seul n'autorise jamais une cible hors périmètre ordinaire
- [ ] Conditionner les campagnes PentAGI au mandat (aujourd'hui : contrôle de périmètre seul)
- [ ] Panneau admin « Mandats & Journal » : compte à rebours d'expiration, révocation en un clic,
      badge d'intégrité de la chaîne, flux des refus
- [ ] Export append-only du journal hors de la machine (S3 WORM ou équivalent)

## Réponse à incident (IR) — confine l'hémorragie

- [x] Détecteurs : intégrité du code source (empreinte de référence), pic d'authentification,
      pic de commandes/paiements, pic de blocages WAF
- [x] Incidents : ouverture depuis les signaux, statut `open`/`contained`/`resolved`, timeline chaînée
      (toute altération est détectée par `verify_timeline()`)
- [x] Confinement : verrouillage du site (503 aux visiteurs, admin conservé), blocage d'IP,
      collecte de preuves — chaque action inscrite dans la timeline
- [x] Preuves : exports JSON hachés + manifest chaîné (`verify_evidence()` nomme le fichier modifié)
- [x] Levée du verrouillage et résolution d'incident
- [ ] Panneau admin IR : scan, liste des incidents, bouton de verrouillage d'urgence, badge d'intégrité
- [ ] Détection d'anomalies Stripe (remboursements en rafale, changement de compte de versement)
- [ ] Procédure de récupération documentée : restauration depuis sauvegarde, mesure RTO/RPO

## V3 — en dernier
- [ ] **Éditeur visuel / de code** (édition dans l'aperçu, export) — repoussé volontairement en V3
- [ ] Export vers React / Next.js
