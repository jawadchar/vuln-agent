"""Central settings — all env var loading lives here."""
import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    """Application configuration loaded from environment variables."""

    # Tenable
    tenable_access_key: str = os.getenv("TENABLE_ACCESS_KEY", "")
    tenable_secret_key: str = os.getenv("TENABLE_SECRET_KEY", "")
    tenable_base_url: str = "https://cloud.tenable.com"

    # NVD
    nvd_api_key: str = os.getenv("NVD_API_KEY", "")
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # CISA KEV
    kev_feed_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )

    # EPSS
    epss_base_url: str = "https://api.first.org/data/1.0/epss"

    # Jira
    jira_base_url: str = os.getenv("JIRA_BASE_URL", "")
    jira_api_token: str = os.getenv("JIRA_API_TOKEN", "")
    jira_user_email: str = os.getenv("JIRA_USER_EMAIL", "")
    jira_project_key: str = os.getenv("JIRA_PROJECT_KEY", "VULN")
    jira_issue_type: str = os.getenv("JIRA_ISSUE_TYPE", "Bug")

    # Slack
    slack_webhook_url: str = os.getenv("SLACK_WEBHOOK_URL", "")

    # Database
    database_url: str = os.getenv(
        "DATABASE_URL",
        "postgresql+asyncpg://vulnagent:vulnagent@localhost:5432/vulnagent",
    )

    # Redis / Celery
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    # CMDB
    cmdb_csv_path: str = os.getenv("CMDB_CSV_PATH", "data/assets.csv")

    # Pipeline
    dry_run: bool = os.getenv("DRY_RUN", "true").lower() == "true"
    triage_output_log: str = os.getenv("TRIAGE_OUTPUT_LOG", "logs/triage_output.jsonl")
    pipeline_schedule_hours: int = int(os.getenv("PIPELINE_SCHEDULE_HOURS", "1"))

    # Chain analysis layer
    anthropic_api_key: str = os.getenv("ANTHROPIC_API_KEY", "")
    chain_analysis_enabled: bool = os.getenv("CHAIN_ANALYSIS_ENABLED", "false").lower() == "true"
    chain_min_findings: int = int(os.getenv("CHAIN_MIN_FINDINGS", "2"))
    chain_min_severity: str = os.getenv("CHAIN_MIN_SEVERITY", "MEDIUM")
    chain_max_findings_per_prompt: int = int(os.getenv("CHAIN_MAX_FINDINGS_PER_PROMPT", "40"))
    chain_max_adjustment: float = float(os.getenv("CHAIN_MAX_ADJUSTMENT", "2.0"))
    chain_model: str = os.getenv("CHAIN_MODEL", "claude-haiku-4-5")
    chain_prompt_version: str = os.getenv("CHAIN_PROMPT_VERSION", "v1")

    # Fixture verification
    fixture_verification_max_age_days: int = int(os.getenv("FIXTURE_VERIFICATION_MAX_AGE_DAYS", "30"))
    fixture_verification_schedule_days: int = int(os.getenv("FIXTURE_VERIFICATION_SCHEDULE_DAYS", "7"))


settings = Settings()
