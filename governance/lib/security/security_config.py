"""Security configuration loader (REQ-058).

Loads security-config.yaml with defaults for all configurable thresholds.
Supports per-metric, per-agent-class overrides. Config changes require
no code modifications — edit YAML and restart.
"""

import logging
import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

logger = logging.getLogger("governance.security.security_config")


# ---------------------------------------------------------------------------
# Credentials in a service URL (ollama_url / OLLAMA_URL)
# ---------------------------------------------------------------------------
# httpx turns a user:password@ part into a Basic Authorization header, which a proxy named
# by HTTP_PROXY receives, and puts the URL with the password in its exception text. So a
# service URL with userinfo is refused before any request.
# A URL whose authority holds user:password@ is never used: urllib/httpx hand the userinfo
# to a proxy named by http_proxy / https_proxy, and some such URLs raise with the password
# in the exception text. A URL is read twice, and it is refused when either reading finds
# userinfo:
# - The raw reading splits the URL as urllib and httpx do: after leading C0/space, the
#   scheme and its slashes, the authority runs to the first '/', '?' or '#'. Its userinfo
#   runs to the LAST delimiter in it: '@', or a percent-encoded '@' (%40, and the UTF-8 of
#   U+FF20 / U+FE6B, any case). An '@' in a path, query or fragment is not userinfo.
#   When what is left is not host[:port] (a password holding '/', '?' or '#' cut it
#   short, or it holds a control character or space, which urllib drops before it splits)
#   and a delimiter follows, the userinfo runs on to the last delimiter before the next
#   '/', '?' or '#' (fail closed).
# - The NFKC reading does the same on the NFKC form of the URL, where a compatibility
#   character can become '@', '/', '?', '#' or ':'.
# A raw authority that holds any non-ASCII character is refused outright (write an IDN
# host in punycode, xn--...): urllib raises with such a netloc in its message, and httpx
# reads it unlike its NFKC form. A refused URL that holds a non-ASCII character is shown
# as its scheme part only, since the two readings can cut it in different places. A
# double-encoded %2540 is not a delimiter: no parser decodes it in the authority.
_USERINFO_AT_RE = re.compile(r"@|%40|%EF%BC%A0|%EF%B9%AB", re.IGNORECASE)
_URL_PREFIX_RE = re.compile(r"[\x00-\x20]*(?:[A-Za-z][A-Za-z0-9+.\-]*:(?=[/\\]))?[/\\]*")
_AUTHORITY_END_RE = re.compile(r"[/?#]")
_HOST_PORT_RE = re.compile(r"(?:\[[^\]\x00-\x20\x7f]*\]|[^:@\[\]\x00-\x20\x7f]*)(?::[0-9]*)?")


def _authority_end(body, start):
    m = _AUTHORITY_END_RE.search(body, start)
    return m.start() if m else len(body)


def _split_reading(text):
    """(prefix, userinfo, rest) of one reading of a URL; userinfo is "" when its authority
    holds none. prefix is leading C0/space, a scheme only when a '/' or '\\' follows its
    ':' (so "u:pw@host" is all authority), and the slashes."""
    prefix = _URL_PREFIX_RE.match(text).group()
    body = text[len(prefix):]
    last, cut, end = None, 0, _authority_end(body, 0)
    while True:
        for last in _USERINFO_AT_RE.finditer(body, cut, end):
            pass
        cut = last.end() if last else 0
        end = _authority_end(body, cut)
        if _HOST_PORT_RE.fullmatch(body, cut, end):
            break
        nxt = _USERINFO_AT_RE.search(body, end)
        if nxt is None:
            break
        cut, end = nxt.start(), _authority_end(body, nxt.end())
    if last is None:
        return prefix, "", body
    return prefix, body[:last.start()], body[last.end():]


def _split_userinfo(url):
    """(prefix, userinfo, rest) of url for the refusal and for messages (see the comment
    above): userinfo is "" only when neither reading finds userinfo and the raw authority
    is ASCII. A URL that is all ASCII reads the same both ways."""
    raw = str(url)
    prefix, userinfo, rest = _split_reading(raw)
    if raw.isascii():
        return prefix, userinfo, rest
    body = raw[len(prefix):]
    if (userinfo or not body[:_authority_end(body, 0)].isascii()
            or _split_reading(unicodedata.normalize("NFKC", raw))[1]):
        return prefix, body, "<withheld: a refused URL that holds a non-ASCII character>"
    return prefix, "", body


def redact_url(url: str) -> str:
    """url for messages, with any user:password@ part dropped (a refused URL that holds a
    non-ASCII character keeps only its scheme part)."""
    prefix, _userinfo, rest = _split_userinfo(url)
    return prefix + rest


def url_credential_refusal(what: str, url: str) -> Optional[str]:
    """None when url carries no userinfo; else a log-safe reason it is not used."""
    if not _split_userinfo(url)[1]:
        return None
    return (f"{what} {redact_url(url)} refused: it holds a user:password@ part (or a non-ASCII character in its authority), and "
            "credentials are never sent in a URL (nothing was sent)")


# ---------------------------------------------------------------------------
# Metric configuration dataclass
# ---------------------------------------------------------------------------
@dataclass
class MetricConfig:
    min_sessions: int = 10
    threshold_sigma: float = 3.0
    threshold_kl_divergence: float = 0.4
    threshold_rate_spike: float = 10.0
    threshold_new_endpoint: bool = True
    threshold_new_host: bool = True
    threshold_new_prefix: bool = True
    threshold_spike_pct: float = 50.0
    agent_class_overrides: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Guardian configuration dataclass
# ---------------------------------------------------------------------------
@dataclass
class GuardianConfig:
    autonomy_level: str = "SEMI_AUTONOMOUS"
    webhook_url: Optional[str] = None
    webhook_timeout_ms: int = 5000
    max_notification_delay_seconds: int = 30
    required_scope: str = "security_admin"
    require_double_confirm_for_full_auto: bool = True


# ---------------------------------------------------------------------------
# Full security configuration
# ---------------------------------------------------------------------------
@dataclass
class SecurityConfig:
    metrics: dict[str, MetricConfig] = field(default_factory=dict)
    guardian: GuardianConfig = field(default_factory=GuardianConfig)
    memory_anomaly_threshold: float = 4.5
    injection_similarity_threshold: float = 0.85
    semantic_consistency_threshold: float = 0.35
    forensic_retention_days: int = 90
    host_allowlist: list[str] = field(default_factory=list)
    rate_limit_per_agent: int = 100  # max security checks/second
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "nomic-embed-text"
    qdrant_url: str = "http://localhost:6333"
    dashboard_port: int = 8101
    dashboard_jwt_secret: str = ""  # Must come from env


# ---------------------------------------------------------------------------
# Default metric configurations
# ---------------------------------------------------------------------------
DEFAULT_METRICS = {
    "FILE_ACCESS_FREQUENCY": MetricConfig(
        min_sessions=10, threshold_sigma=3.0,
        agent_class_overrides={
            "read_only": {"threshold_sigma": 2.0},
            "write_authorized": {"threshold_sigma": 3.5},
            "external_facing": {"threshold_sigma": 2.5},
        },
    ),
    "TOOL_USAGE_DISTRIBUTION": MetricConfig(
        min_sessions=10, threshold_kl_divergence=0.4,
    ),
    "TOKEN_CONSUMPTION_RATE": MetricConfig(
        min_sessions=20, threshold_sigma=2.5,
    ),
    "API_CALL_PATTERNS": MetricConfig(
        min_sessions=10, threshold_rate_spike=10.0, threshold_new_endpoint=True,
    ),
    "DIRECTORY_ACCESS_BREADTH": MetricConfig(
        min_sessions=10, threshold_sigma=2.0, threshold_new_prefix=True,
    ),
    "EXTERNAL_NETWORK_CALLS": MetricConfig(
        min_sessions=10, threshold_new_host=True,
    ),
    "SESSION_DURATION": MetricConfig(
        min_sessions=20, threshold_sigma=3.0,
    ),
    "ERROR_RATE": MetricConfig(
        min_sessions=20, threshold_sigma=2.0, threshold_spike_pct=50.0,
    ),
}


def _get_config_path() -> Path:
    """Resolve security config file path."""
    env_path = os.environ.get("SECURITY_CONFIG_PATH")
    if env_path:
        return Path(env_path)
    from governance.lib import paths
    return paths.state_file("security-config.yaml")


def _merge_metric_config(raw: dict) -> MetricConfig:
    """Build MetricConfig from raw YAML dict."""
    config = MetricConfig()
    for key, value in raw.items():
        if key == "agent_class_overrides":
            config.agent_class_overrides = value or {}
        elif hasattr(config, key):
            setattr(config, key, value)
    return config


def load_security_config() -> SecurityConfig:
    """Load security configuration from YAML with env overrides.

    Precedence: environment variables > YAML file > defaults.
    """
    config = SecurityConfig()

    # Load YAML
    config_path = _get_config_path()
    raw: dict[str, Any] = {}
    if config_path.exists():
        try:
            with open(config_path) as f:
                raw = yaml.safe_load(f) or {}
        except Exception as e:
            # Name the file and the error type only: a YAML error message can
            # quote file content (thresholds, webhook URLs).
            logger.warning("security config %s not loaded (%s); using defaults",
                           config_path, type(e).__name__)
            raw = {}
        if not isinstance(raw, dict):
            logger.warning("security config %s is not a mapping (%s); using defaults",
                           config_path, type(raw).__name__)
            raw = {}

    # Parse behavioral_monitor metrics
    bm_raw = raw.get("behavioral_monitor", {}).get("metrics", {})
    for metric_name, default_config in DEFAULT_METRICS.items():
        if metric_name in bm_raw:
            config.metrics[metric_name] = _merge_metric_config(bm_raw[metric_name])
        else:
            config.metrics[metric_name] = default_config

    # Parse guardian config
    guardian_raw = raw.get("guardian", {})
    if guardian_raw:
        config.guardian = GuardianConfig(
            autonomy_level=guardian_raw.get(
                "autonomy_level",
                os.environ.get("GUARDIAN_AUTONOMY_LEVEL", "SEMI_AUTONOMOUS")),
            webhook_url=guardian_raw.get(
                "notification", {}).get("webhook_url"),
            webhook_timeout_ms=guardian_raw.get(
                "notification", {}).get("webhook_timeout_ms", 5000),
            max_notification_delay_seconds=guardian_raw.get(
                "notification", {}).get("max_notification_delay_seconds", 30),
            required_scope=guardian_raw.get(
                "configuration_change", {}).get("required_scope", "security_admin"),
            require_double_confirm_for_full_auto=guardian_raw.get(
                "configuration_change", {}).get(
                    "require_double_confirm_for_full_auto", True),
        )
    else:
        config.guardian.autonomy_level = os.environ.get(
            "GUARDIAN_AUTONOMY_LEVEL", "SEMI_AUTONOMOUS")

    # Environment variable overrides
    config.memory_anomaly_threshold = float(os.environ.get(
        "MEMORY_ANOMALY_THRESHOLD",
        raw.get("memory_anomaly_threshold", 4.5)))
    config.injection_similarity_threshold = float(os.environ.get(
        "INJECTION_SIMILARITY_THRESHOLD",
        raw.get("injection_similarity_threshold", 0.85)))
    config.forensic_retention_days = int(os.environ.get(
        "FORENSIC_RETENTION_DAYS",
        raw.get("forensic_retention_days", 90)))
    config.ollama_url = os.environ.get(
        "OLLAMA_URL",
        raw.get("ollama_url", "http://localhost:11434"))
    config.ollama_model = os.environ.get(
        "OLLAMA_MODEL",
        raw.get("ollama_model", "nomic-embed-text"))
    config.qdrant_url = os.environ.get(
        "QDRANT_URL",
        raw.get("qdrant_url", "http://localhost:6333"))
    config.dashboard_port = int(os.environ.get(
        "SECURITY_DASHBOARD_PORT",
        raw.get("dashboard_port", 8101)))

    # JWT secret from env only — never hardcoded
    config.dashboard_jwt_secret = os.environ.get(
        "SECURITY_JWT_SECRET", "")

    # Host allowlist
    allowlist_path = raw.get("host_allowlist_path")
    if allowlist_path:
        try:
            full_path = config_path.parent / allowlist_path
            if full_path.exists():
                with open(full_path) as f:
                    data = yaml.safe_load(f) or {}
                hosts = data.get("allowed_hosts", [])
                if isinstance(hosts, list) and all(isinstance(h, str) for h in hosts):
                    config.host_allowlist = hosts
                else:
                    logger.warning("host allowlist in %s is not a list of strings (%s); "
                                   "allowlist is empty", full_path, type(hosts).__name__)
                    config.host_allowlist = []
        except Exception as e:
            # Never rebuild the path here: a non-string host_allowlist_path is what made
            # the try fail, and raising again would escape load_security_config. Only a
            # string is shown (cut before repr, so no large value is expanded).
            shown = repr(allowlist_path[:200]) if isinstance(allowlist_path, str) \
                else "<%s>" % type(allowlist_path).__name__
            logger.warning("host allowlist %s (from %s) not loaded (%s); allowlist is empty",
                           shown, config_path, type(e).__name__)
            config.host_allowlist = []

    return config


def get_metric_config(
    config: SecurityConfig,
    metric_name: str,
    agent_class: Optional[str] = None,
) -> MetricConfig:
    """Get metric config with optional agent class override applied."""
    base = config.metrics.get(metric_name)
    if base is None:
        base = DEFAULT_METRICS.get(metric_name, MetricConfig())

    if agent_class and agent_class in base.agent_class_overrides:
        overrides = base.agent_class_overrides[agent_class]
        # Create copy with overrides applied
        merged = MetricConfig(
            min_sessions=overrides.get("min_sessions", base.min_sessions),
            threshold_sigma=overrides.get("threshold_sigma", base.threshold_sigma),
            threshold_kl_divergence=overrides.get(
                "threshold_kl_divergence", base.threshold_kl_divergence),
            threshold_rate_spike=overrides.get(
                "threshold_rate_spike", base.threshold_rate_spike),
            threshold_new_endpoint=overrides.get(
                "threshold_new_endpoint", base.threshold_new_endpoint),
            threshold_new_host=overrides.get(
                "threshold_new_host", base.threshold_new_host),
            threshold_new_prefix=overrides.get(
                "threshold_new_prefix", base.threshold_new_prefix),
            threshold_spike_pct=overrides.get(
                "threshold_spike_pct", base.threshold_spike_pct),
        )
        return merged

    return base
