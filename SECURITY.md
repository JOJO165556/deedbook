# Politique de sécurité

## Signalement responsable de vulnérabilité

La sécurité et la détection d'altération sont la raison d'être de Deedbook. Si vous découvrez une faille de sécurité ou une vulnérabilité cryptographique, je vous remercie de me la signaler de manière responsable et confidentielle avant toute divulgation publique.

### Comment signaler une vulnérabilité

Ne créez pas de ticket ou d'issue publique sur GitHub pour signaler une vulnérabilité.

Veuillez utiliser en priorité le canal privé GitHub, ou le courriel en secours :
1. **Private vulnerability reporting (GitHub, canal privilégié)** : ouvrez un rapport confidentiel via l'onglet [Security / Advisories](https://github.com/JOJO165556/deedbook/security/advisories/new) du dépôt GitHub.
2. **Courriel (en secours)** : si le canal privé GitHub n'est pas utilisable, écrivez à `hounkpatijosue2020@gmail.com` avec pour objet `[SECURITY] Vulnérabilité Deedbook`.

Veuillez inclure dans votre rapport :
* La version de Deedbook concernée (serveur ou SDK) ou le commit de la branche `main`.
* La description détaillée de la vulnérabilité et son impact potentiel.
* Les étapes pour reproduire le problème ou un scénario de démonstration (PoC).
* Tout correctif ou atténuation suggéré.

### Engagements et délais

Je suis l'unique mainteneur et je travaille sur ce projet pendant mon temps libre. Je m'engage au mieux :
* **Accusé de réception** : sous 7 jours.
* **Évaluation initiale** : sous 14 jours.
* **Divulgation coordonnée** : convenue d'un commun accord sous 90 jours au plus (prolongeable d'un commun accord selon la complexité du correctif).

## Versions prises en charge

Projet expérimental : seuls la dernière version publiée et la branche `main` reçoivent des correctifs.

## Règles de recherche et environnement de test

* **Instance isolée uniquement** : vos recherches et tests doivent être réalisés exclusivement sur votre propre instance locale ou sur un environnement que vous contrôlez. Ne ciblez jamais des services ou déploiements tiers.
* **Pas de récompense financière** : aucun programme de prime aux bogues (bug bounty) n'est proposé. En revanche, les personnes signalant une vulnérabilité de manière constructive sont remerciées publiquement dans les notes de version si elles le souhaitent.
* **Bonne foi** : je ne chercherai pas à engager de poursuites contre les chercheurs qui agissent de bonne foi et dans le strict respect de ce cadre.

## Périmètre et modèle de menace

Avant de soumettre un rapport, veuillez consulter le [Modèle de menace](docs/modele-de-menace.md).

### Dans le périmètre :
* Altération, suppression ou réordonnancement d'événements sans détection lors de la commande `deedbook verify`.
* Échappement de contexte ou injection SQL dans le pipeline d'ingestion.
* Contournement de l'isolation des rôles `deedbook_ingest` ou `deedbook_read`.
* Fuite de données censées être masquées ou hachées.
* Déni de service causé par une faille du code (entrée malformée, boucle CPU ou allocation anormale qui plante ou bloque le moteur de façon persistante).

### Hors périmètre :
* Déni de service purement volumétrique (saturation de la bande passante réseau ou inondation de requêtes sans faille logicielle sous-jacente).
* Vulnérabilités situées dans des dépendances tierces (FastAPI, Psycopg, PostgreSQL, Uvicorn, etc.), à signaler en amont à leurs projets respectifs.
* Mauvaises configurations d'un déploiement particulier (clés secrètes par défaut conservées en production, ports internes exposés sans pare-feu, etc.).
* Compromission conjointe par un attaquant disposant d'un accès administrateur total (root / superutilisateur PostgreSQL) ET de la clé privée de signature Ed25519 du serveur (scénario ATK-04).
* Événements falsifiés directement en base sans passer par le moteur d'audit lorsqu'aucun ancrage externe ou rapprochement pgAudit n'est activé (limite connue de conception, voir le modèle de menace).
* Ingénierie sociale ou hameçonnage.

## Limites connues (v1.0.x)

* **Authentification d'ingestion (à partir de `1.0.1`)** : le serveur applique le rejet strict par défaut (`401` sur jeton inconnu ou désactivé, `403` sur nom d'application non autorisé pour ce jeton). Les lignes historiques portant `untrusted_app = true` issues de versions antérieures (`1.0.0`) restent immuables en base et doivent être considérées comme non fiables.
* **Séparation lecture / écriture** : les jetons d'ingestion (`dbk_...`) ne donnent aucun accès en lecture, et les jetons de lecture (`dbr_...`) ne donnent aucun accès en écriture. `DEEDBOOK_ADMIN_TOKEN` reste le jeton opérateur, à portée transverse. La lecture limitée à une application se provisionne avec `deedbook project read-token <nom>`.
* **Rotation de la clé de signature (`DEEDBOOK_SIGNING_KEY`)** : en `1.0.x`, `deedbook verify` n'acceptait qu'une seule clé courante. À partir de la `1.1` (sur `main`), chaque lot porte un `key_id` et `DEEDBOOK_PREVIOUS_SIGNING_KEYS` (graines ou clés publiques `pub:<base64>`) permet de vérifier l'historique après rotation ; les lots antérieurs sans `key_id` restent vérifiables avec ce trousseau.
