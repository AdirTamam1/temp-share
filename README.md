# Ephemeral Secure Share

A zero-login, zero-knowledge, self-destructing text and link sharing application built for fast cross-device transfers (PC to phone) without leaving permanent traces in chat histories or email.

## Architecture

```mermaid
flowchart LR
    User["Browser (Web Crypto AES-256-GCM)"] -->|"POST /api/shares (Ciphertext + IV)"| API["FastAPI Container (EC2 / Docker)"]
    User -->|"POST /api/shares/{code}/reveal"| API
    API -->|"SELECT ... FOR UPDATE + Atomic DELETE"| DB[("PostgreSQL 16 (Private RDS Subnet)")]
    GHA["GitHub Actions CI/CD"] -->|"ruff + pytest (Postgres Service)"| GHCR["GitHub Container Registry"]
    GHCR -->|"SSH Deploy"| API
    TF["Terraform IaC"] -->|"VPC, Public/Private Subnets, Security Groups"| API
    TF --> DB
```

## Security & Engineering Design Decisions

1. **Zero-Knowledge Browser Encryption (Web Crypto API)**
   - Notes are encrypted client-side with **AES-256-GCM** using **PBKDF2-SHA256** (150,000 iterations + random 16-byte salt) before leaving the browser.
   - **Split-code mode (default):** Generates an 8-character typable code (`XXXX-XXXX`, e.g., `K7M9-P2X4`). Only the first 4 characters (`K7M9`) go to the server to look up the encrypted blob; the last 4 characters (`P2X4`) never leave the browser and derive the decryption key locally (or travel inside the `#k=` URL fragment on QR scans).
   - **Custom passphrase mode (optional):** Gives a 4-character lookup code (`K7M9`) paired with your own secret passphrase for higher offline brute-force resistance.
2. **Brute-Force & Collision Protection**
   - Uses an unambiguous 32-character alphabet (`secrets.choice` on the server; rejection-sampled `crypto.getRandomValues` on the client).
   - Only **SHA-256 hashes** of lookup codes are persisted in PostgreSQL (`shares.code_hash`).
   - Sliding-window per-IP rate limiting returns HTTP `429` with `Retry-After` headers.
3. **Race-Condition-Safe "Burn After Reading"**
   - Uses `SELECT ... FOR UPDATE` inside a database transaction paired with an immediate `DELETE` when `burn_after_read = true`, preventing concurrent requests from reading a one-time secret twice.
   - Reveal uses explicit user-triggered `POST /api/shares/{code}/reveal` rather than a link-level `GET` so messaging-app preview crawlers do not accidentally burn secrets.
4. **Automatic Cleanup & Defense in Depth**
   - Every reveal filters `expires_at > NOW()`, and a background asyncio task periodically purges unread expired rows.
   - Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `/api/*`).
   - Docker image runs as a non-root user (`appuser`).

## Project Structure

```text
ephemeral-share/
├── backend/
│   ├── app/
│   │   ├── config.py        # Pydantic environment settings
│   │   ├── main.py          # FastAPI routes, rate limiting, security headers, cleanup loop
│   │   ├── rate_limit.py    # Thread-safe sliding-window rate limiter
│   │   ├── schemas.py       # Request/response validation schemas
│   │   └── store.py         # PostgreSQL ShareStore (FOR UPDATE) & InMemoryShareStore
│   ├── static/
│   │   └── index.html       # Dark-mode Tailwind UI + Web Crypto + QR generator
│   ├── tests/
│   │   ├── test_shares.py               # Unit, validation, expiry, rate-limit & race tests
│   │   └── test_postgres_integration.py # Live PostgreSQL concurrency tests
│   ├── Dockerfile
│   ├── pyproject.toml
│   └── requirements.txt
├── terraform/
│   ├── main.tf              # VPC, public/private subnets, security groups, EC2 & RDS
│   ├── variables.tf
│   ├── outputs.tf
│   └── user_data.sh.tftpl
├── .github/workflows/
│   └── deploy.yml           # Lint + pytest (Postgres) -> GHCR build -> SSH EC2 deploy
├── docker-compose.yml
└── .env.example
```

## Quick Start (Local with Docker Compose)

```bash
cp .env.example .env
docker compose up --build
```

Open `http://localhost:8000` in your browser (`http://localhost` is a secure context for Web Crypto API).

## Running Tests Locally

Without Docker (runs API, validation, rate-limit, expiry, and thread-concurrency tests):

```bash
cd backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
ruff check app tests
pytest -v
```

With PostgreSQL running (also runs `test_postgres_integration.py` against real Postgres row locks):

```bash
TEST_DATABASE_URL="postgresql://postgres:postgres@localhost:5432/ephemeral_share" pytest -v
```

## Deploying to AWS with Terraform

> **Cost Notice:** Provisioning EC2 + RDS incurs AWS hourly charges outside Free Tier limits (and AWS charges for public IPv4 addresses). Run `terraform destroy` when finished demoing, and set an AWS Budget alert.
>
> **HTTPS Notice:** Browsers restrict `crypto.subtle` (Web Crypto) to `https://` and `http://localhost`. Before sharing across devices on a public EC2 IP, place a reverse proxy with TLS (such as Caddy with a DuckDNS domain or an ALB/CloudFront distribution) in front of EC2.

1. Push this repository to GitHub so the CI workflow builds and publishes `ghcr.io/<your-username>/ephemeral-share:latest` (ensure the GHCR package visibility is Public, or log into GHCR on EC2).
2. Configure variables and apply Terraform:

```bash
cd terraform
terraform init
terraform apply \
  -var="db_password=REPLACE_WITH_STRONG_PASSWORD" \
  -var="allowed_ssh_cidr=YOUR_PUBLIC_IP/32" \
  -var="key_name=your-aws-keypair" \
  -var="container_image=ghcr.io/your-username/ephemeral-share:latest"
```

3. Enable automatic CD in GitHub repository settings:
   - Secrets: `EC2_HOST`, `EC2_USER` (`ec2-user`), `EC2_SSH_KEY`
   - Repository variable: `DEPLOY_ENABLED=true`
