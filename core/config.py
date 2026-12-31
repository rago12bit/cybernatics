"""Runtime configuration from environment variables (12-factor)."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from core.secrets.resolve import resolve_secret


def _default_database() -> str:
    """A local SQLite file; the one made before the rename in 3.2.0, if that is what is here."""
    old = Path("bulwark.db").is_file() and not Path("sekurova.db").exists()
    return "sqlite:///bulwark.db" if old else "sqlite:///sekurova.db"


@dataclass(frozen=True)
class Settings:
    database_url: str
    redis_url: str
    s3_endpoint: str | None
    s3_access_key: str
    s3_secret_key: str
    s3_bucket: str
    api_token: str
    workdir: Path
    upload_dir: Path
    max_upload_bytes: int
    cors_origins: tuple[str, ...] = ("http://localhost:3000",)
    # GitHub App integration (Week 30, ADR-0017). All empty by default: the integration is simply
    # off (the webhook endpoint 404s) until a real App is registered and these are set.
    github_app_id: str = ""
    github_app_private_key: str = (
        ""  # PEM; `\n` escapes are unescaped, since most secret stores flatten them
    )
    github_webhook_secret: str = ""
    # The GitHub accounts (user or organization logins, lowercased) whose App installations are
    # served. Empty serves every installation, which is only right for an App registered as private
    # ("Only on this account"): a public App can be installed by anyone, and each installation
    # becomes a Sekurova organization whose pull requests get scanned on this server.
    github_app_allowed_accounts: frozenset[str] = frozenset()
    # Envelope encryption (Week 47, plan §22.2, ADR-0032). Both empty by default: callers that need
    # a core.secrets.openbao.OpenBaoClient construct it explicitly and get a clear error at the
    # point of use if these are unset, the same "off means off, not a silent no-op" posture as the
    # GitHub App integration above.
    openbao_addr: str = ""
    openbao_token: str = ""
    # Cost-per-scan dashboard (plan §23, Week 50): both tunable per deployment, since neither is
    # knowable from inside this codebase -- see core/observability/cost.py's own docstring for why
    # the defaults are explicitly placeholders, not real billing figures.
    compute_cost_per_second_usd: float = 0.0003
    llm_cost_per_1k_tokens_usd: float | None = (
        None  # None -> core.observability.cost's per-model table
    )
    # Hosted mode (Week 53, ADR-0038): Semgrep's community/Pro rules are licensed for internal
    # business use only (ADR-006), which offering scans as a service to other people is not. False
    # (self-host, the only mode this project ships configured for today) changes nothing; a real
    # hosted deployment sets this to switch the SAST default to Opengrep and refuse "semgrep".
    hosted_mode: bool = False
    # Uploaded reports are parsed in the scanner sandbox (ADR-0040, `core.imports.parsers.sandbox`).
    # True is the default and the only safe production setting; False parses in the worker's own
    # process and exists for tests and for local development without Docker.
    ingest_sandbox: bool = True
    # Where evidence-attachment download links point (Week 59, plan §43.2, threat T24): ideally an
    # origin of its own with no cookies, so a file that slips past "always download" still cannot
    # reach the app's origin. Empty: the API's own origin (which uses bearer tokens, not cookies).
    attachments_origin: str = ""
    # The longest a risk acceptance may run (plan §44.2; the policy gate's rule is 90 days too).
    risk_acceptance_max_days: int = 90
    # Sign-in (Week 75, plan §51). The session cookie is `Secure` unless turned off for plain-HTTP
    # local development; `web_url` is where a finished sign-in lands, `api_public_url` is what the
    # identity provider calls back.
    session_cookie_secure: bool = True
    web_url: str = "http://localhost:3000"
    api_public_url: str = "http://localhost:8000"
    # API rate limits (api.rate_limit): requests a minute per token, session or anonymous address,
    # and failed sign-ins per address in ten minutes before it may only use credentials that
    # worked. 0 turns either off.
    rate_limit_per_minute: int = 600
    rate_limit_auth_failures: int = 30

    @property
    def ingest_dir(self) -> Path:
        """Uploaded reports waiting to be parsed or confirmed. Deliberately *not* under
        `upload_dir`: the periodic scratch cleanup deletes anything there after two hours, which
        would delete a previewed upload while a person is still deciding. These files' lifetime is
        managed from the import record's own status instead
        (`core.maintenance.expire_stale_imports`)."""
        return self.workdir / "ingest"

    @staticmethod
    def from_env() -> Settings:
        workdir = Path(os.environ.get("SEKUROVA_WORKDIR", tempfile.gettempdir())) / "sekurova-work"
        return Settings(
            database_url=os.environ.get("SEKUROVA_DATABASE_URL") or _default_database(),
            redis_url=os.environ.get("SEKUROVA_REDIS_URL", "redis://localhost:6379/0"),
            s3_endpoint=os.environ.get("SEKUROVA_S3_ENDPOINT") or None,
            s3_access_key=os.environ.get("SEKUROVA_S3_ACCESS_KEY", ""),
            s3_secret_key=os.environ.get("SEKUROVA_S3_SECRET_KEY", ""),
            s3_bucket=os.environ.get("SEKUROVA_S3_BUCKET", "bulwark-artifacts"),
            api_token=resolve_secret("SEKUROVA_API_TOKEN", kv_path="bulwark/api-token"),
            workdir=workdir,
            upload_dir=workdir / "uploads",
            max_upload_bytes=int(os.environ.get("SEKUROVA_MAX_UPLOAD_BYTES", 100 * 1024 * 1024)),
            cors_origins=tuple(
                o.strip()
                for o in os.environ.get("SEKUROVA_CORS_ORIGINS", "http://localhost:3000").split(",")
                if o.strip()
            ),
            github_app_id=os.environ.get("SEKUROVA_GITHUB_APP_ID", ""),
            github_app_private_key=resolve_secret(
                "SEKUROVA_GITHUB_APP_PRIVATE_KEY", kv_path="bulwark/github-app-private-key"
            ).replace("\\n", "\n"),
            github_webhook_secret=resolve_secret(
                "SEKUROVA_GITHUB_WEBHOOK_SECRET", kv_path="bulwark/github-webhook-secret"
            ),
            github_app_allowed_accounts=frozenset(
                a.strip().lower()
                for a in os.environ.get("SEKUROVA_GITHUB_APP_ALLOWED_ACCOUNTS", "").split(",")
                if a.strip()
            ),
            openbao_addr=os.environ.get("SEKUROVA_OPENBAO_ADDR", ""),
            openbao_token=os.environ.get("SEKUROVA_OPENBAO_TOKEN", ""),
            compute_cost_per_second_usd=float(
                os.environ.get("SEKUROVA_COMPUTE_COST_PER_SECOND_USD", 0.0003)
            ),
            llm_cost_per_1k_tokens_usd=(
                float(os.environ["SEKUROVA_LLM_COST_PER_1K_TOKENS_USD"])
                if "SEKUROVA_LLM_COST_PER_1K_TOKENS_USD" in os.environ
                else None
            ),
            hosted_mode=os.environ.get("SEKUROVA_HOSTED_MODE", "").strip().lower()
            in ("1", "true", "yes"),
            ingest_sandbox=os.environ.get("SEKUROVA_INGEST_SANDBOX", "1").strip().lower()
            not in ("0", "false", "no"),
            attachments_origin=os.environ.get("SEKUROVA_ATTACHMENTS_ORIGIN", "")
            .strip()
            .rstrip("/"),
            risk_acceptance_max_days=_days(os.environ.get("SEKUROVA_RISK_ACCEPTANCE_MAX_DAYS")),
            session_cookie_secure=os.environ.get("SEKUROVA_SESSION_COOKIE_SECURE", "true").lower()
            not in ("0", "false", "no"),
            web_url=os.environ.get("SEKUROVA_PUBLIC_URL", "http://localhost:3000").rstrip("/"),
            api_public_url=os.environ.get(
                "SEKUROVA_API_PUBLIC_URL", "http://localhost:8000"
            ).rstrip("/"),
            rate_limit_per_minute=_count("SEKUROVA_RATE_LIMIT_PER_MINUTE", 600),
            rate_limit_auth_failures=_count("SEKUROVA_RATE_LIMIT_AUTH_FAILURES", 30),
        )


def _count(name: str, default: int) -> int:
    """A limit from the environment: a whole number, 0 for off. Anything else fails startup."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    if not raw.isdigit():
        raise ValueError(f"{name} must be a whole number (0 turns it off), not {raw!r}")
    return int(raw)


def scratch_dir() -> Path:
    """Base dir for per-scan temp workspaces.

    Must be a path that is identical on the host and inside the worker container, because scanner
    containers are launched via the host Docker daemon and bind-mount these paths.
    """
    d = Settings.from_env().workdir / "tmp"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _days(raw: str | None, default: int = 90) -> int:
    """1 to 365 days; anything else is the default (a typo must not lift the cap)."""
    try:
        n = int((raw or "").strip())
    except ValueError:
        return default
    return n if 1 <= n <= 365 else default
