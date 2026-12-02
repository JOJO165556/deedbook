# Rapport de fiabilité : Deedbook

- **Date** : 2026-12-02 (UTC)
- **Versions** : banc complet exécuté sur `server/v1.0.1` + `sdk/v1.0.1` (`ghcr.io/jojo165556/deedbook:v1.0.1`, `sha256:9e0c0f27389a5009176ecb07dc3eb1cb2e750fe923aabb36348c003e5f7a15dd`), complété par `server/v1.1.0` (`sha256:709f8ce2f94220fde838d3b31443821694af8ebd5fa1091b1bf9223860ec75f6`) et `deedbook-sdk 1.1.0` (rotation `key_id` + `AsyncAuditClient`)
- **Environnement** : Linux (Docker), PostgreSQL 16 (base Deedbook), PostgreSQL 18 (Pagila), PostgreSQL 16 (Conduit/RealWorld), Python 3.13

## 1. Banc d'essai applicatif et base de données

- **Démarrage et santé (`v1.0.1`)** : l'image publiée `ghcr.io/jojo165556/deedbook:v1.0.1` démarre sans configuration externe (`DEFAULT_POLICY`), répond `200 {"status":"ok"}` sur `/health`, et `deedbook init` / `deedbook doctor` valident les rôles (`deedbook_ingest`, `deedbook_read`, `deedbook_migrate`).
- **Base tierce (Pagila, PostgreSQL 18)** : référence de charge sur la base seule (Deedbook non branché), `pgbench` personnalisé sur `payment` et `rental` (`50` clients, `4` threads, `15s`) : `1 292` transactions, `0` échec, `83.25 TPS`, latence moyenne `600.6 ms`. Le mode « base tierce avec pgAudit + `deedbook reconcile` » n'est pas validé dans ce banc.
- **Application asynchrone (Conduit / RealWorld, FastAPI)** : intégration de `deedbook-sdk` via `BackgroundTasks` sur l'inscription, la mise à jour utilisateur, la création, la modification et la suppression d'article. La suite du dépôt contient `1` test unitaire (`1 passed in 0.29s`) ; le trafic d'audit provient d'un cycle CRUD manuel (`4` événements) et de charges synthétiques.

## 2. Résultats des scénarios de fiabilité

| # | Scénario | Résultat | Mesures observées |
|---|---|---|---|
| 1 | Altération SQL directe | **Réussi** | Trigger d'immuabilité bloque `UPDATE` ; en cas d'altération en base, `deedbook verify` détecte et localise l'événement altéré. |
| 2 | Suppression d'un événement | **Réussi** | Trigger d'immuabilité bloque `DELETE` ; en cas de suppression en base, `deedbook verify` signale la rupture de séquence, de `prev_hash` et du lot. |
| 3 | Arrêt de `deedbook-server` pendant le trafic | **Réussi** | Mesure comparative (`8` `POST /api/users` par mode) : sans SDK `avg=1 323.5 ms` (`p50=1 179.7 ms`), SDK + serveur actif `avg=852.2 ms` (`p50=816.1 ms`), SDK + serveur arrêté `avg=698.5 ms` (`p50=673.8 ms`), `HTTP 201` sur `100 %` des requêtes. |
| 4 | Mauvaise clé API / timeout réseau côté SDK `1.0.1` | **Réussi** | Aucune exception vers l'hôte : `401` purgé immédiatement (`dropped=1`, `pending=0`), port fermé absorbé en `62.6 ms` (`send_timeout=0.5s`, `pending=1`, `dropped=0`). |
| 5 | 80 requêtes parallèles | **Réussi** | `80/80` `HTTP 202` en `10.00 s` (`40` workers), `0` trou et `0` doublon dans `integrity_seq`, `deedbook verify` `rc=0` en `1.96 s`. |
| 6 | `pg_dump` puis restauration | **Réussi** | Dump/restore PostgreSQL 16 validé par `deedbook verify` (`rc=0` en `2.66 s`). |
| 7 | Rotation des clés de signature | **Réussi (`1.1.0`)** | Support de `key_id` + `DEEDBOOK_PREVIOUS_SIGNING_KEYS` (graines ou clés publiques `pub:<base64>`) validé en suite automatisée (`test_key_rotation_with_key_id_and_legacy_null`, `92 passed`) avec compatibilité arrière pour les lots `1.0.x` sans `key_id`. |
| 8 | 100 000 événements | **Réussi** | `1 000` lots de `100` événements (`8` workers) : `1 000/1 000` en `HTTP 202` (`0` erreur) en `258.48 s` (`386.9 ev/s`), latence par lot `avg=2 059 ms`, `p50=1 986 ms`, `p95=3 081 ms`. `deedbook verify` sur `100 086` événements (`1 086` lots) : `rc=0` en `106.74 s`. L'ingestion est sérialisée par un verrou unique sur `chain_state`, ce qui borne le débit maximal à cette architecture. |
| 9 | Troncature de fin de chaîne | **Limite connue** | Suppression du dernier événement et de son lot : `deedbook verify` seul retourne `rc=0` car aucun `prev_hash` n'est rompu. Détectable uniquement avec ancrage externe régulier (`deedbook anchor`) ou point de contrôle externe. |
| 10 | Réécriture complète de la chaîne sans clé Ed25519 | **Réussi** | Chaîne SHA-256 intégralement recalculée depuis le genesis sans la clé de signature : `deedbook verify` retourne `rc=1` et signale `Signature invalide pour le lot ...` sur tous les lots (`7/7`). |
| 11 | Authentification stricte (`401` / `403`) | **Réussi** | Jeton inconnu : `HTTP 401` ; jeton valide avec autre nom d'application : `HTTP 403` ; `COUNT(audit_events)` inchangé (`8 -> 8`). |

## 3. Non couvert et limites connues

- **Rapprochement pgAudit (`deedbook reconcile`) sur base tierce** : non validé sur Pagila (image sans `pgaudit`).
- **Ancrage externe (`deedbook anchor`)** : non testé contre un serveur RFC 3161 / HTTP tiers en conditions réelles.
- **Multi-projets et très gros volumes** : tests menés jusqu'à `100 086` événements sur une chaîne unique ; comportements au-delà du million d'événements et sous contention multi-applications non mesurés.
