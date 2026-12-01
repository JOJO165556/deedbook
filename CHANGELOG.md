# Changelog

## server/v1.0.1

### Changements incompatibles

- **Authentification d'ingestion stricte** : les applications non enregistrées ou avec jeton inconnu/désactivé reçoivent désormais `HTTP 401` (`unauthorized`), et un jeton valide envoyé pour un autre nom d'application reçoit `HTTP 403` (`forbidden`) au lieu de `HTTP 202` avec `untrusted_app = true`.
- **Marche à suivre** : enregistrer chaque application avant tout envoi via `deedbook project add <nom>`.
- **Réponse `202` allégée** : le champ `untrusted_app` est retiré de la réponse `POST /v1/events` (`BatchResponse`). La colonne `untrusted_app` reste présente en base et dans `GET /v1/events` pour l'audit des lignes historiques.

### Correctifs

- **Démarrage Docker et `pip`** : intégration d'une politique par défaut (`DEFAULT_POLICY`) et support strict de `DEEDBOOK_POLICY_PATH` (plus de `FileNotFoundError: '/deedbook.toml'` dans l'image publiée).
- **Masquage des erreurs internes** : les réponses `500` renvoient un `error_id` corrélé aux logs serveur sans exposer l'exception ni les noms de tables ; `/health` (`503`) et les erreurs JSON (`422`) n'exposent plus les détails d'exception bruts.
- **Journalisation sécurité** : les échecs d'authentification (`401`/`403`) sont journalisés côté serveur (IP source et nom d'app assaini) sans jamais enregistrer le jeton.
