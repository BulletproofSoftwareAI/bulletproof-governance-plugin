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

from governance.lib import yamlcompat as yaml  # PyYAML when present, else the stdlib subset parser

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


def _merge_metric_config(raw: dict, base: Optional[MetricConfig] = None) -> MetricConfig:
    """Build a MetricConfig from a raw YAML dict, starting from base (the metric's own
    default) so a partial entry never falls back to the looser generic MetricConfig().
    Raises TypeError on a key whose value has the wrong type."""
    import copy
    config = copy.deepcopy(base) if base is not None else MetricConfig()
    if not isinstance(raw, dict):
        raise TypeError("metric entry is %s, not a mapping" % type(raw).__name__)
    for key, value in raw.items():
        if key == "agent_class_overrides":
            if value is not None and not isinstance(value, dict):
                raise TypeError("agent_class_overrides is %s" % type(value).__name__)
            config.agent_class_overrides = value or {}
        elif hasattr(config, key):
            want = type(getattr(config, key))
            if want is bool:
                ok = isinstance(value, bool)
            elif want in (int, float):
                ok = isinstance(value, (int, float)) and not isinstance(value, bool)
            else:
                ok = isinstance(value, want)
            if not ok:
                raise TypeError("%s is %s, not %s" % (key, type(value).__name__, want.__name__))
            setattr(config, key, want(value) if want in (int, float) else value)
    return config


def _section(name: str, source, fn) -> None:
    """Run one section's parser; on any error keep that section's defaults and say so."""
    try:
        fn()
    except Exception as e:
        logger.warning("security config %s: section %s not loaded (%s); using its defaults",
                       source, name, type(e).__name__)


def _mapping(raw: dict, key: str) -> dict:
    v = raw.get(key, {})
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise TypeError("%s is %s, not a mapping" % (key, type(v).__name__))
    return v


def _number(raw: dict, key: str, default, kind):
    v = raw.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise TypeError("%s is %s, not a number" % (key, type(v).__name__))
    return kind(v)


_AUTONOMY_LEVELS = ("ADVISORY", "SEMI_AUTONOMOUS", "FULLY_AUTONOMOUS")


def _autonomy_level(value, where: str, source) -> str:
    """value as a known level (case-insensitive), else SEMI_AUTONOMOUS with a warning.
    Before the per-section parser, an unknown level fell through the guardian unchanged,
    which acted as FULLY_AUTONOMOUS (no downgrade)."""
    if isinstance(value, str) and value.upper() in _AUTONOMY_LEVELS:
        return value.upper()
    logger.warning("security config %s: %s is not a known level; using SEMI_AUTONOMOUS",
                   source, where)
    return "SEMI_AUTONOMOUS"


def _bare_name(value) -> Optional[str]:
    """A host_allowlist_path that stays in the config's own dir: a plain file name."""
    if isinstance(value, str) and value and "/" not in value and "\\" not in value \
            and value not in (".", "..") and "\x00" not in value:
        return value
    return None


def load_security_config() -> SecurityConfig:
    """Load security configuration from YAML with env overrides.

    Precedence: environment variables > YAML file > defaults. With GOVERNANCE_POLICY_DIR
    set (root-owned policy files, see governance/lib/paths.py read_policy) the file comes
    only from that dir, SECURITY_CONFIG_PATH is ignored, and the env overrides that could
    loosen the guard (thresholds, retention, autonomy level) or send its embedding checks
    to another Ollama (OLLAMA_URL) are ignored: a refused or
    missing file gives the dataclass defaults, which equal the shipped template.
    Each section is parsed on its own; a section of the wrong shape keeps its defaults
    and logs a warning, so one bad value never drops the whole file (or raises).
    """
    from governance.lib import paths

    config = SecurityConfig()
    policy = paths.policy_dir() is not None
    raw: dict[str, Any] = {}
    allowlist_text = None

    if policy:
        r = paths.read_policy("security-config.yaml")
        source = r.path or "security-config.yaml"
        text = r.text
    else:
        source = _get_config_path()
        text = None
        if source.exists():
            try:
                text = paths._read_nofollow(source, check=False, nofollow=False)
            except Exception as e:
                logger.warning("security config %s not loaded (%s); using defaults",
                               source, type(e).__name__)
    if text is not None:
        try:
            raw = yaml.safe_load(text) or {}
        except Exception as e:
            # Name the file and the error type only: a YAML error message can
            # quote file content (thresholds, webhook URLs).
            logger.warning("security config %s not loaded (%s); using defaults",
                           source, type(e).__name__)
            raw = {}
        if not isinstance(raw, dict):
            logger.warning("security config %s is not a mapping (%s); using defaults",
                           source, type(raw).__name__)
            raw = {}

    # behavioral_monitor metrics: each metric on its own, from its own default.
    for metric_name, default_config in DEFAULT_METRICS.items():
        config.metrics[metric_name] = default_config

    def _metrics():
        metrics = _mapping(_mapping(raw, "behavioral_monitor"), "metrics")
        for metric_name, default_config in DEFAULT_METRICS.items():
            if metric_name in metrics:
                def one(m=metric_name, d=default_config):
                    config.metrics[m] = _merge_metric_config(metrics[m], d)
                _section("behavioral_monitor.metrics." + metric_name, source, one)
    _section("behavioral_monitor", source, _metrics)

    # guardian
    env_level = None if policy else os.environ.get("GUARDIAN_AUTONOMY_LEVEL")

    def _guardian():
        g = _mapping(raw, "guardian")
        if not g:
            if env_level is not None:
                config.guardian.autonomy_level = _autonomy_level(
                    env_level, "GUARDIAN_AUTONOMY_LEVEL", source)
            return
        notification = _mapping(g, "notification")
        change = _mapping(g, "configuration_change")
        # A bad level falls back for that key only; the webhook and the rest still apply.
        level = _autonomy_level(g.get("autonomy_level", env_level or "SEMI_AUTONOMOUS"),
                                "guardian.autonomy_level", source)
        webhook = notification.get("webhook_url")
        if webhook is not None and not isinstance(webhook, str):
            raise TypeError("webhook_url is %s" % type(webhook).__name__)
        scope = change.get("required_scope", "security_admin")
        if not isinstance(scope, str) or not scope:
            raise TypeError("required_scope must be a non-empty string")
        confirm = change.get("require_double_confirm_for_full_auto", True)
        if not isinstance(confirm, bool):
            raise TypeError("require_double_confirm_for_full_auto is not a bool")
        config.guardian = GuardianConfig(
            autonomy_level=level,
            webhook_url=webhook,
            webhook_timeout_ms=_number(notification, "webhook_timeout_ms", 5000, int),
            max_notification_delay_seconds=_number(
                notification, "max_notification_delay_seconds", 30, int),
            required_scope=scope,
            require_double_confirm_for_full_auto=confirm,
        )
    _section("guardian", source, _guardian)

    # Thresholds: env > YAML > defaults, except in policy mode (YAML > defaults only).
    def _env(name):
        return None if policy else os.environ.get(name)

    def _thresholds():
        v = _env("MEMORY_ANOMALY_THRESHOLD")
        config.memory_anomaly_threshold = float(v) if v is not None else _number(
            raw, "memory_anomaly_threshold", 4.5, float)
    _section("memory_anomaly_threshold", source, _thresholds)

    def _injection():
        v = _env("INJECTION_SIMILARITY_THRESHOLD")
        config.injection_similarity_threshold = float(v) if v is not None else _number(
            raw, "injection_similarity_threshold", 0.85, float)
    _section("injection_similarity_threshold", source, _injection)

    def _retention():
        v = _env("FORENSIC_RETENTION_DAYS")
        config.forensic_retention_days = int(v) if v is not None else _number(
            raw, "forensic_retention_days", 90, int)
    _section("forensic_retention_days", source, _retention)

    # Service wiring (not guard strictness): env still wins in every mode, but for the
    # Ollama address, which in policy mode comes from the policy file or is the default.
    def _str(key, env, default):
        v = raw.get(key, default)
        if env is not None:
            v = os.environ.get(env, v)
        if not isinstance(v, str):
            raise TypeError("%s is %s, not a string" % (key, type(v).__name__))
        return v

    def _wiring():
        config.ollama_url = _str("ollama_url", None if policy else "OLLAMA_URL",
                                 "http://localhost:11434")
        config.ollama_model = _str("ollama_model", "OLLAMA_MODEL", "nomic-embed-text")
        config.qdrant_url = _str("qdrant_url", "QDRANT_URL", "http://localhost:6333")
    _section("service urls", source, _wiring)

    def _port():
        v = os.environ.get("SECURITY_DASHBOARD_PORT")
        config.dashboard_port = int(v) if v is not None else _number(
            raw, "dashboard_port", 8101, int)
    _section("dashboard_port", source, _port)

    # JWT secret from env only — never hardcoded
    config.dashboard_jwt_secret = os.environ.get(
        "SECURITY_JWT_SECRET", "")

    # Host allowlist: a plain file name in the same dir as the config (never a path).
    allowlist_value = raw.get("host_allowlist_path")
    if allowlist_value is not None or policy:
        name = _bare_name(allowlist_value) if allowlist_value is not None else None
        if allowlist_value is not None and name is None:
            shown = repr(allowlist_value[:200]) if isinstance(allowlist_value, str) \
                else "<%s>" % type(allowlist_value).__name__
            logger.warning("host allowlist %s (from %s) is not a plain file name in the "
                           "config's dir; allowlist is empty", shown, source)
        elif name is not None:
            if policy:
                if name != "host-allowlist.yaml":
                    logger.warning("host allowlist %r (from %s): with a policy dir only "
                                   "host-allowlist.yaml is read; allowlist is empty", name, source)
                else:
                    allowlist_text = paths.read_policy("host-allowlist.yaml").text
            else:
                full_path = Path(source).parent / name
                if full_path.exists():
                    try:
                        allowlist_text = paths._read_nofollow(full_path, check=False, nofollow=False)
                    except Exception as e:
                        logger.warning("host allowlist %r (from %s) not loaded (%s); "
                                       "allowlist is empty", name, source, type(e).__name__)
        if allowlist_text is not None:
            try:
                data = yaml.safe_load(allowlist_text) or {}
                hosts = data.get("allowed_hosts", []) if isinstance(data, dict) else None
            except Exception as e:
                logger.warning("host allowlist %r (from %s) not loaded (%s); allowlist is empty",
                               name, source, type(e).__name__)
                hosts = []
            if isinstance(hosts, list) and all(isinstance(h, str) for h in hosts):
                config.host_allowlist = hosts
            else:
                logger.warning("host allowlist %r (from %s) is not a list of strings (%s); "
                               "allowlist is empty", name, source, type(hosts).__name__)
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
