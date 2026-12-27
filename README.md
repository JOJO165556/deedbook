# deedbook

**English** · [Français](README.fr.md)

Tamper-evident audit logging engine for **PostgreSQL**: any modification or deletion of an audit event becomes detectable. It records who did what, correlates application actions with database operations, and flags direct SQL writes. It does not prevent tampering by an attacker who controls both the engine server and its signing keys: it makes it detectable.

> [!WARNING]
> Experimental, unaudited. Do not rely on it as sole legal evidence.

[![CI](https://github.com/JOJO165556/deedbook/actions/workflows/ci.yml/badge.svg)](https://github.com/JOJO165556/deedbook/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/deedbook-sdk?logo=pypi&logoColor=white)](https://pypi.org/project/deedbook-sdk/)
[![Docker](https://img.shields.io/badge/docker-ghcr.io-blue?logo=docker&logoColor=white)](https://github.com/JOJO165556/deedbook/pkgs/container/deedbook)
[![Python](https://img.shields.io/badge/python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![PostgreSQL](https://img.shields.io/badge/postgresql-16-336791?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Security Policy](https://img.shields.io/badge/security-policy-green.svg)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

![deedbook demo: event recording, SQL tampering and detection via deedbook verify](docs/assets/demo.gif)

---

## Key Features

* **Continuous cryptographic chaining**: each event references the hash of the previous one through a strictly ordered database sequence (continuous SHA-256 digests, immediate detection of breaks, edits, or insertions).
* **Signed batch receipts and checkpoints**: each ingestion batch produces a signed receipt and each archive run produces a checkpoint sealed with an Ed25519 asymmetric signature.
* **Host application resilience**: the Python SDK (`deedbook-sdk`) isolates the caller via a bounded in-memory queue and a non-blocking background worker; collector outages never crash or stall the host application.
* **Least-privilege PostgreSQL roles**:
  * `deedbook_ingest`: `INSERT` only; reading and mutating are strictly denied.
  * `deedbook_read`: `SELECT` only.
  * Immutability triggers blocking `UPDATE`, `DELETE`, and `TRUNCATE` for application roles.
* **Personal data masking**: secret-keyed HMAC hashing (irreversible, yet comparable for audit queries), partial masking, or field removal according to configured policies (aligned with data minimization and privacy principles, including Togolese data protection law).
* **pgAudit reconciliation (ATK-05)**: periodic correlation between direct database writes logged by pgAudit and ingested events to surface unattributed SQL mutations.
* **Sealed archiving and controlled purge**: the administrative archive command exports and signs expired events. Database deletion (`deedbook purge`) is forbidden to application roles and requires a prior signed checkpoint recorded in `archive_checkpoints` under a dedicated administrative role.
* **External anchoring**: periodic publication of chain digests to an external destination outside the local operator's control (RFC 3161 / third-party HTTP). Anchoring under the same control plane provides no protection against joint compromise.

---

## Tech Stack

| Component | Technology | Role |
|---|---|---|
| **Language** | Python 3.13 | Ingestion server, admin CLI, and client SDK |
| **Web API** | FastAPI, Starlette, Uvicorn | Async HTTP ingestion API and Pydantic validation |
| **Database** | PostgreSQL 16 + pgAudit | Relational storage, strict constraints, and low-level SQL auditing |
| **DB Driver** | Psycopg 3 (C binary) | Native driver with JSONB and composed query support |
| **Cryptography** | Cryptography (PyCA) | Ed25519 signatures, SHA-256 digests, and HMAC-SHA256 |
| **Packaging** | Docker, uv, hatchling | Multi-stage builds, multi-arch images (`amd64`/`arm64`) |
| **CI / CD** | GitHub Actions, GHCR | Weekly CVE audit, Gitleaks scan, automated builds and releases |

---

## Quick Start

### Option A: Production Deployment (Docker)

```bash
# 1. Clone the repository and enter the directory
git clone https://github.com/JOJO165556/deedbook.git
cd deedbook

# 2. Configure environment variables
cp .env.example .env
# Set DEEDBOOK_SIGNING_KEY and DEEDBOOK_HMAC_KEY (32-byte base64 keys)

# 3. Initialize the database and PostgreSQL roles
docker compose -f deploy/docker-compose.prod.yml run --rm api deedbook init

# 4. Start the production stack (pinned 1.1.1 image)
docker compose -f deploy/docker-compose.prod.yml up -d
```

### Option B: Local Development (with uv)

```bash
# 1. Clone and install dependencies
git clone https://github.com/JOJO165556/deedbook.git
cd deedbook/server
uv sync

# 2. Initialize the database and run diagnostics
uv run deedbook init
uv run deedbook doctor

# 3. Register a project and start the API
uv run deedbook project add my-app
uv run deedbook serve --port 8000
```

---

## Application Integration (SDK)

`deedbook-sdk` is available on PyPI (or directly from the git repository):

```bash
# Install from PyPI
pip install deedbook-sdk

# Or install directly from GitHub
# pip install "deedbook-sdk @ git+https://github.com/JOJO165556/deedbook.git#subdirectory=sdk-python"
```

Use `AuditClient` for synchronous applications (WSGI / scripts) and `AsyncAuditClient` for asynchronous applications (FastAPI / ASGI).

### Automatic ASGI Middleware (FastAPI)

```python
import os
from fastapi import FastAPI
from deedbook_sdk import AuditClient, DeedbookASGIMiddleware

audit_client = AuditClient(
    engine_url="http://localhost:8000",
    api_token=os.environ["DEEDBOOK_TOKEN"],
    app_name="my-app",
)

app = FastAPI()
app.add_middleware(DeedbookASGIMiddleware, client=audit_client)
```

### Manual Business Event Emission

```python
audit_client.emit({
    "action": "authz_change",
    "actor": {"type": "human", "end_user": "admin@domain.com", "role": "security"},
    "resource": {"type": "record", "id": "acc_102", "name": "accounts"},
    "result": {"status": "success"},
    "change": {"before": {"role": "editor"}, "after": {"role": "admin"}},
})
```

---

## Admin CLI Commands

```bash
# Project and token management
deedbook project add <name>          # Register a project and generate its ingestion token
deedbook project read-token <name>   # Issue or rotate its read token (dbr_)
deedbook project revoke-read-token <name>  # Revoke the read token

# Verification and cryptography
deedbook verify                      # Validate SHA-256 chain continuity and Ed25519 signatures
deedbook anchor                      # Publish current chain digest to external anchor endpoint

# Retention and archiving
deedbook archive --before 2026-01-01 # Export and sign expired events
deedbook purge --before 2026-01-01   # Purge archived rows after signed checkpoint validation

# Security reconciliation
deedbook reconcile --log pgaudit.log # Detect unattributed direct database writes

# System diagnostics
deedbook doctor                      # Check clock sync, effective DB permissions, and config
```

---

## Documentation

Note: technical documentation in `docs/` is currently written in French.

* [Technical Architecture Guide](docs/architecture.md): cryptographic topology, transaction lifecycle, and trust boundaries.
* [Event Specification v1.0](docs/specification-evenement-audit.md): canonical JSON schema, typing, and masking policies.
* [Threat Model](docs/modele-de-menace.md): STRIDE analysis and attack test suite ATK-01 through ATK-10.
* [Reliability Report](docs/reliability.md): benchmark on Pagila and [Conduit (RealWorld)](https://github.com/JOJO165556/fastapi-realworld-example/tree/deedbook-integration), measurements, and known limits.
* [Security Policy](SECURITY.md): responsible vulnerability disclosure process.
* [Architecture Decision Records (ADR)](docs/adr/): decision log D001 through D010.
* [Operations Runbook](docs/runbook-exploitation.md): emergency procedures, key rotation, and incident recovery.

---

## License

Distributed under the [MIT License](LICENSE). Copyright (c) 2026 JOJO165556.
