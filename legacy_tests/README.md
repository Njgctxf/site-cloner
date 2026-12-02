# Tests archivés

Ces tests couvrent des modules qui ne sont plus montés dans `app.py` :

- comptes / abonnements (`accounts.py`, `security/plans.py`)
- marketplace (`shop.py`)
- console de sécurité montée via `init_security()` (`security/`)

Ils sont conservés pour référence, mais ne font plus partie du cœur « outil de web design »
(cloner + Studio + export). Ils échoueront tels quels : les routes correspondantes
n'existent plus dans l'application actuelle.

Le cœur est couvert par les tests restés à la racine (`test_jobs.py`,
`test_rea_cloner.py`, `test_editor_ops.py`) et par les tests autonomes de `security/`.
