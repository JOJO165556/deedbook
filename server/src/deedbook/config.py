"""Configuration du moteur : secrets en variables d'environnement,
politique dans `deedbook.toml`. Refus de démarrer si quelque chose manque."""

import copy
import logging
import os
import tomllib
from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("deedbook.config")

REPO_ROOT = Path(__file__).resolve().parents[3]
POLICY_PATH = REPO_ROOT / "deedbook.toml"

DEFAULT_POLICY: dict = {
    "project": {
        "name": "deedbook",
        "description": "Politique par défaut intégrée",
    },
    "modules": {"enabled": []},
    "retention": {"default_days": 365},
    "masking": {"fields": []},
    "ingestion": {
        "batch_max_events": 100,
        "batch_max_bytes": 262144,
        "send_timeout_seconds": 2.0,
    },
}


class Settings(BaseSettings):
    """Secrets et réglages d'exécution, sourcés depuis l'environnement."""

    model_config = SettingsConfigDict(
        env_prefix="DEEDBOOK_",
        env_file=REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: SecretStr = Field(min_length=1)
    signing_key: SecretStr = Field(min_length=1)
    previous_signing_keys: SecretStr | None = None
    hmac_key: SecretStr = Field(min_length=1)
    admin_token: SecretStr = Field(min_length=1)
    ingest_url: SecretStr | None = None
    read_url: SecretStr | None = None
    anchor_url: str | None = None
    webhook_url: str | None = None
    port: int = 8000


def _parse_policy_file(path: Path) -> dict:
    with path.open("rb") as f:
        return tomllib.load(f)


def load_policy_with_source(path: Path | None = None) -> tuple[dict, str]:
    """Charge la politique projet et retourne (politique, source).

    Si DEEDBOOK_POLICY_PATH est défini mais introuvable ou invalide, lève une erreur
    franche sans jamais basculer silencieusement sur DEFAULT_POLICY.
    """
    if path is not None:
        if not path.is_file():
            raise RuntimeError(f"Fichier de politique introuvable: {path}")
        return _parse_policy_file(path), str(path.resolve())

    explicit = os.environ.get("DEEDBOOK_POLICY_PATH")
    if explicit:
        explicit_path = Path(explicit)
        if not explicit_path.is_file():
            raise RuntimeError(f"DEEDBOOK_POLICY_PATH introuvable: {explicit_path}")
        return _parse_policy_file(explicit_path), str(explicit_path.resolve())

    for candidate in (Path("deedbook.toml"), POLICY_PATH):
        if candidate.is_file():
            return _parse_policy_file(candidate), str(candidate.resolve())

    return copy.deepcopy(DEFAULT_POLICY), "DEFAULT_POLICY (intégrée)"


def load_policy(path: Path | None = None) -> dict:
    """Charge la politique projet (DEEDBOOK_POLICY_PATH, fichier local ou défaut)."""
    data, _ = load_policy_with_source(path)
    return data


class ConfigError(SystemExit):
    """Levée quand la configuration est incomplète ou invalide."""

    def __init__(self, missing: list[str]):
        names = ", ".join(sorted(missing))
        super().__init__(
            f"Configuration incomplète - variables manquantes : {names}\n"
            "Copiez .env.example en .env puis lancez `deedbook init`."
        )


def get_settings() -> Settings:
    """Retourne les settings ou refuse de démarrer en listant le manque."""
    from pydantic import ValidationError

    try:
        return Settings()
    except ValidationError as exc:
        missing = sorted(
            err["loc"][0].upper()
            for err in exc.errors()
            if err["type"] == "missing" and err.get("loc")
        )
        raise ConfigError([f"DEEDBOOK_{name}" for name in missing]) from exc


@lru_cache(maxsize=1)
def policy() -> dict:
    data, source = load_policy_with_source()
    if source.startswith("DEFAULT_POLICY"):
        logger.warning("Politique absente, utilisation de %s", source)
    else:
        logger.info("Politique chargée depuis %s", source)
    return data
