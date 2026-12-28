# Changelog

## Non publié

- **Jetons de lecture par application** : `deedbook project read-token` émet un jeton `dbr_` limité aux événements de l'application. `DEEDBOOK_ADMIN_TOKEN` conserve la lecture transverse. Réactiver une application désactivée révoque son jeton de lecture. Un jeton sans préfixe `dbr_` est refusé avant toute connexion à PostgreSQL.

## server/v1.1.1

- **Archivage & purge** : sérialisation des colonnes `UUID` dans `deedbook archive`, gestion transactionnelle du trigger `audit_events_immutable` dans `deedbook purge`, enregistrement du vrai curseur `(last_seq, last_hash)` dans `archive_checkpoints`, et reprise de `deedbook verify` après purge.
- **Intégrité & schéma SQL** : ajout de la contrainte `audit_events_chain_not_null` (`0005_chain_not_null.sql`), protection contre les hashs `NULL` et abréviation des hashs à 12 caractères dans `verify_chain`.
- **Performance API** : déport de l'ingestion DB synchrone et de l'envoi des webhooks critiques dans `run_in_threadpool`, sans double lecture de `deedbook.toml`.
- **Sécurité Docker & dépendances** : mise à jour de `filelock` (`4.3.3`), scan Trivy en CI et suppression de `pip`/`ensurepip` en runtime dans l'image Docker.

## sdk/v1.1.1

- **Middlewares ASGI & WSGI** : alignement complet des événements émis sur le schéma serveur v1.0 (`action` mappée depuis la méthode HTTP, `actor` système avec `service_account`, `resource.type = "other"`, `result.status` dans `success`/`denied`/`error`, défaut `500` sur exception non gérée, et borne `app_name` à 64 caractères).

## server/v1.1.0

- **Rotation de clé de signature (`key_id`)** : ajout de la colonne `key_id` sur `deedbook.audit_batches` (`0004_batch_key_id.sql`) et prise en charge de `DEEDBOOK_PREVIOUS_SIGNING_KEYS` (graines ou clés publiques `pub:<base64>`) dans `deedbook verify`, avec compatibilité arrière pour les lots `1.0.x` sans `key_id`.
- **Sécurité & observabilité** : filtrage des séparateurs Unicode dans les logs d'authentification et journalisation des en-têtes `Authorization` absents ou vides.

## sdk/v1.1.0

- **Client asynchrone natif (`AsyncAuditClient`)** : client basé sur `httpx.AsyncClient` (`async with`, `await client.emit(...)`, `await client.flush()`, `asyncio.Lock`).
- **Support ASGI** : `DeedbookASGIMiddleware` accepte désormais `AuditClient` et `AsyncAuditClient`.

## server/v1.0.1

### Changements incompatibles

- **Authentification d'ingestion stricte** : les applications non enregistrées ou avec jeton inconnu/désactivé reçoivent désormais `HTTP 401` (`unauthorized`), et un jeton valide envoyé pour un autre nom d'application reçoit `HTTP 403` (`forbidden`) au lieu de `HTTP 202` avec `untrusted_app = true`.
- **Marche à suivre** : enregistrer chaque application avant tout envoi via `deedbook project add <nom>`.
- **Réponse `202` allégée** : le champ `untrusted_app` est retiré de la réponse `POST /v1/events` (`BatchResponse`). La colonne `untrusted_app` reste présente en base et dans `GET /v1/events` pour l'audit des lignes historiques.

### Correctifs

- **Démarrage Docker et `pip`** : intégration d'une politique par défaut (`DEFAULT_POLICY`) et support strict de `DEEDBOOK_POLICY_PATH` (plus de `FileNotFoundError: '/deedbook.toml'` dans l'image publiée).
- **Masquage des erreurs internes** : les réponses `500` renvoient un `error_id` corrélé aux logs serveur sans exposer l'exception ni les noms de tables ; `/health` (`503`) et les erreurs JSON (`422`) n'exposent plus les détails d'exception bruts.
- **Journalisation sécurité** : les échecs d'authentification (`401`/`403`) sont journalisés côté serveur (IP source et nom d'app assaini) sans jamais enregistrer le jeton.
