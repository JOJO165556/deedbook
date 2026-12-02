## Description

<!-- Décrivez brièvement les changements apportés et leur objectif. -->

## Issue liée

<!-- Exemple : Closes #12 ou Refs #12 -->

## Type de changement

- [ ] Correction de bug (`fix`)
- [ ] Nouvelle fonctionnalité (`feat`)
- [ ] Documentation (`docs`)
- [ ] Refactorisation / Maintenance (`refactor` / `chore`)
- [ ] CI / Déploiement (`ci`)

## Liste de vérification avant revue

- [ ] Le code respecte les règles de formatage et de lint (`uv run ruff format --check .` et `uv run ruff check .`) pour `server` et/ou `sdk-python`.
- [ ] Les tests passent localement (`uv run pytest -q --tb=short`).
- [ ] Le hook pre-commit anti-secrets a été exécuté et aucune clé ou donnée sensible n'est incluse.
- [ ] Si une migration SQL est ajoutée ou modifiée, elle est idempotente et testée avec `ON_ERROR_STOP=1`.
- [ ] La documentation (`README.md`, `docs/`, `CHANGELOG.md`) a été mise à jour si nécessaire.
