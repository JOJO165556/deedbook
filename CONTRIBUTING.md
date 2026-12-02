# Guide de contribution

Merci pour ton intérêt pour Deedbook. Voici les règles pour proposer une contribution propre et vérifiable.

## Environnement de développement

1. Cloner le dépôt et installer les dépendances avec `uv` (Python 3.13 requis) :
   ```bash
   cd server && uv sync --all-extras
   cd ../sdk-python && uv sync --all-extras
   ```
2. Démarrer un PostgreSQL 16 local pour les tests serveur et appliquer les migrations :
   ```bash
   docker run -d --name deedbook-dev-db \
     -e POSTGRES_USER=deedbook -e POSTGRES_PASSWORD=deedbook -e POSTGRES_DB=deedbook \
     -p 5432:5432 postgres:16
   for f in server/migrations/*.sql; do
     PGPASSWORD=deedbook psql -v ON_ERROR_STOP=1 -h localhost -p 5432 -U deedbook -d deedbook -f "$f"
   done
   ```
3. Activer le hook pre-commit anti-secrets du dépôt (`core.hooksPath = .githooks`) et ne jamais committer de fichier `.env` ou de clé.

## Qualité et tests avant PR

- **Serveur** (`cd server`) :
  ```bash
  uv run ruff format --check .
  uv run ruff check .
  uv run pytest -q --tb=short
  ```
- **SDK Python** (`cd sdk-python`) :
  ```bash
  uv run ruff format --check .
  uv run ruff check .
  uv run pytest -q --tb=short
  ```

## Conventions de commit et Pull Requests

- Commits au style nominal : `type(scope): description` (ex. `feat(chain): ...`, `fix(sdk): ...`, `docs(core): ...`).
- Toute PR cible `main` (historique linéaire, squash-merge) et doit passer les checks requis (`Lint + Tests`, `Smoke test Docker`, `CodeQL`).
- Lier les issues concernées dans la description de la PR (`Closes #...` ou `Refs #...`).

## Sécurité

Ne jamais ouvrir d'issue publique pour une vulnérabilité : suivre la procédure privée décrite dans [SECURITY.md](SECURITY.md).
