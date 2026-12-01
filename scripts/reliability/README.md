# Scripts du banc d'essai de fiabilité

Scripts reproductibles utilisés pour valider `docs/reliability.md` sur une instance de laboratoire dédiée.

## Prérequis

- Docker et PostgreSQL 16 (base Deedbook dédiée dont le nom doit se terminer par `_lab` ou `deedbook`).
- Base tierce optionnelle pour les tests de charge seuls :
  ```bash
  git clone https://github.com/devrimgunduz/pagila.git
  cd pagila && docker compose up -d
  ```
  (PostgreSQL 18 requis ; note : l'image standard de Pagila n'inclut pas `pgaudit`).
- Variables d'environnement : `DEEDBOOK_ENGINE_URL`, `DEEDBOOK_DATABASE_URL`, `DEEDBOOK_API_TOKEN`, `DEEDBOOK_APP_NAME`.

## Exécution

```bash
python scripts/reliability/run_scenarios.py
```

Le script vérifie que `DEEDBOOK_DATABASE_URL` cible bien une base locale de test avant toute opération destructive (tests d'altération et de troncature).
