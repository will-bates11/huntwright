"""Detections aimed at agent-speed and cloud-control-plane intrusion patterns.

Thresholds are heuristics. They are documented in docs/detections.md and will both
miss slow operators and fire on legitimate automation.
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from datetime import datetime

from huntwright.detect.stages import (
    AI_INVOKE,
    AI_OUTCOME_OK,
    AI_RESOURCE_IDENTITY,
    AI_SETUP,
    AZURE_AI_ACCOUNT,
    NETWORK_KEY,
    PERSON_KEY,
    PLATFORM_SOURCES,
    PLATFORM_STAGE_BRANCHES,
    SENSITIVE_STAGES,
)
from huntwright.models import Entity, stable_id

# Shared SQL fragments. Column names are fixed; values are not interpolated from logs.
_SUSPICIOUS_WEB = """
(
  lower(coalesce(url_path, '')) LIKE '%../%'
  OR lower(coalesce(url_path, '')) LIKE '%..%2f%'
  OR lower(coalesce(url_path, '')) LIKE '%cmd.exe%'
  OR lower(coalesce(url_path, '')) LIKE '%powershell%'
  OR lower(coalesce(url_path, '')) LIKE '%/bin/sh%'
  OR lower(coalesce(url_path, '')) LIKE '%union select%'
  OR lower(coalesce(url_path, '')) LIKE '%'' or %'
  OR lower(coalesce(url_path, '')) LIKE '%<script%'
  OR lower(coalesce(url_path, '')) LIKE '%shell.aspx%'
  OR lower(coalesce(url_path, '')) LIKE '%webshell%'
  OR lower(coalesce(event_action, '')) LIKE '%webshell%'
)
"""

_PRIV = """
(
  lower(coalesce(event_action, '')) LIKE '%add member to role%'
  OR lower(coalesce(event_action, '')) LIKE '%roleassignments/write%'
  OR lower(coalesce(event_action, '')) LIKE '%runcommand%'
  OR lower(coalesce(event_action, '')) LIKE '%run command%'
  OR lower(coalesce(target_resource, '')) LIKE '%global administrator%'
  OR lower(coalesce(target_resource, '')) LIKE '%privileged role administrator%'
  OR lower(coalesce(target_resource, '')) LIKE '%privileged authentication administrator%'
  OR lower(coalesce(url_path, '')) LIKE '%/directoryroles/%'
  OR lower(coalesce(url_path, '')) LIKE '%/rolemanagement/directory%'
)
"""

_CRED = """
(
  lower(coalesce(url_path, '')) LIKE '%/secrets%'
  OR lower(coalesce(event_action, '')) LIKE '%secret%'
  OR lower(coalesce(event_action, '')) LIKE '%credential%'
  OR lower(coalesce(event_action, '')) LIKE '%password%'
  OR lower(coalesce(process_command_line, '')) LIKE '%lsass%'
  OR lower(coalesce(target_resource, '')) LIKE '%key vault%'
  OR lower(coalesce(url_path, '')) LIKE '%/security/informationprotection%'
)
"""

# Entra result codes that are sign-in interrupts (MFA required, keep-me-signed-in, MFA
# registration), not credential failures. Counting them as failures makes every busy
# NAT address look like a sprayer.
_INTERRUPTS = "('50074', '50076', '50079', '50140', '50072', '50097', '50125', '50158', '50199', '500121')"

_CLASS = f"""
CASE
  WHEN event_category = 'web' AND {_SUSPICIOUS_WEB} THEN 'foothold'
  WHEN {_PRIV} THEN 'priv_esc'
  WHEN {_CRED} THEN 'credential'
  WHEN lower(coalesce(url_path, '')) LIKE '%/users%'
    OR lower(coalesce(url_path, '')) LIKE '%/groups%'
    OR lower(coalesce(event_action, '')) LIKE '%list users%' THEN 'recon'
  WHEN lower(coalesce(process_command_line, '')) LIKE '% -enc%'
    OR lower(coalesce(process_command_line, '')) LIKE '%encodedcommand%'
    OR lower(coalesce(process_command_line, '')) LIKE '%frombase64string%'
    OR lower(coalesce(parent_process_name, '')) IN ('w3wp.exe', 'httpd', 'nginx', 'php-cgi')
      AND process_command_line IS NOT NULL THEN 'execution'
  WHEN lower(coalesce(event_action, '')) LIKE '%inboxrule%'
    OR lower(coalesce(event_action, '')) LIKE '%add service principal credentials%'
    OR lower(coalesce(event_action, '')) LIKE '%certificates and secrets%' THEN 'persistence'
  WHEN event_category = 'email' THEN 'collection'
  ELSE NULL
END
"""


# A person or workload: the stages.py key, else the account id (Graph logs carry only the
# object id). Agent checks group by this and the source address.
_IDENTITY = f"coalesce({PERSON_KEY}, lower(nullif(user_id, '')), {AI_RESOURCE_IDENTITY})"

# Sign-ins that show the person was at that network: an interactive identity-provider
# sign-in, not an SSO hop into an app (a stolen session makes those without a password).
_IDP_SIGN_IN = """event_outcome = 'success' AND (
    (log_product = 'okta' AND event_action = 'user.session.start')
    OR (log_product = 'google_workspace' AND event_action = 'login_success')
    OR (log_product = 'entra' AND lower(coalesce(event_dataset, '')) = 'signinlogs')
)"""

# An AWS, Google Cloud, Okta or Google Workspace event from a network vouched for its identity. Speed and
# volume checks leave these out: pipelines, scanners and coding agents on their usual
# networks are fast by design. Other sources carry no vouching and stay in.
_ROUTINE_PLATFORM = f"(log_product IN {PLATFORM_SOURCES} AND vouched)"

# Days an identity must use a network before it counts as theirs without a sign-in.
VOUCH_DAYS = 3


def _vouched_ctes() -> str:
    """CTEs ident (events with identity, network and stage), vouch_nets and scored.

    A network is vouched for an identity when the identity signed in to the identity
    provider from it, or used it on VOUCH_DAYS or more distinct days in the case. Agent
    checks and platform chains need at least one event from a network that is not vouched,
    which keeps coding agents, pipelines and scanners on their usual networks quiet. A
    case shorter than VOUCH_DAYS vouches only by sign-in.
    """
    return f"""
    ident AS (
        SELECT *,
            {PERSON_KEY} AS person,
            {_IDENTITY} AS identity,
            CASE WHEN nullif(source_ip, '') IS NULL THEN NULL ELSE {NETWORK_KEY} END AS net,
            CASE {PLATFORM_STAGE_BRANCHES} ELSE {_CLASS} END AS class
        FROM events_deduped
        WHERE event_time IS NOT NULL
    ),
    vouch_nets AS (
        SELECT identity, net FROM ident
        WHERE identity IS NOT NULL AND net IS NOT NULL
        GROUP BY 1, 2
        HAVING count(DISTINCT CAST(event_time AS DATE)) >= {VOUCH_DAYS}
        UNION
        SELECT identity, net FROM ident
        WHERE identity IS NOT NULL AND net IS NOT NULL AND {_IDP_SIGN_IN}
    ),
    scored AS (
        SELECT e.*, v.identity IS NOT NULL AS vouched
        FROM ident e
        LEFT JOIN vouch_nets v ON v.identity = e.identity AND v.net = e.net
    )"""


# Sign-ins as the spray analytics count them, each once. events_deduped already folds two
# exports of one table (Sentinel and Elastic, say). The Unified Audit Log keeps its own copy
# of each Entra sign-in under the sign-in's time, where SigninLogs has the time it was
# logged, so that copy is dropped when SigninLogs holds the same account, address and
# outcome logged from 5 minutes before to 15 minutes after it. Accounts are compared
# without case, because the two logs write the same name in different case.
_SPRAY_EVENTS = """(
    SELECT d.* REPLACE (lower(d.user_name) AS user_name)
    FROM events_deduped d
    WHERE NOT (
        d.log_service = 'signinlogs'
        AND coalesce(d.event_dataset, '') = 'ual'
        AND EXISTS (
            SELECT 1 FROM events_deduped s
            WHERE s.log_service = 'signinlogs'
              AND coalesce(s.event_dataset, '') <> 'ual'
              AND s.event_outcome = d.event_outcome
              AND s.source_ip = d.source_ip
              AND lower(s.user_name) = lower(d.user_name)
              AND s.event_time BETWEEN d.event_time - INTERVAL 5 MINUTE AND d.event_time + INTERVAL 15 MINUTE
        )
    )
) AS spray_events"""


def _sessions(
    *, entity: str, where: str, gap_minutes: int, select: str, having: str, table: str = "events", extra: str = ""
) -> str:
    """Group rows per entity into sessions split by gaps longer than gap_minutes.

    Grouping over the whole case merges unrelated episodes from one entity (an address
    used on Monday and again on Friday) so the span limit rejects both. Splitting on
    idle gaps keeps each episode separate.
    """
    return f"""
    WITH base AS (
        SELECT {entity} AS entity, event_time{extra}
        FROM {table}
        WHERE ({where}) AND event_time IS NOT NULL
    ),
    marked AS (
        SELECT *,
            CASE WHEN lag(event_time) OVER (PARTITION BY entity ORDER BY event_time) IS NULL
                   OR date_diff('minute', lag(event_time) OVER (PARTITION BY entity ORDER BY event_time), event_time)
                      > {gap_minutes}
                 THEN 1 ELSE 0 END AS new_sess
        FROM base
    ),
    sess AS (
        SELECT *, sum(new_sess) OVER (
            PARTITION BY entity ORDER BY event_time ROWS UNBOUNDED PRECEDING
        ) AS sess_id
        FROM marked
    )
    SELECT {select}
    FROM sess
    WHERE entity IS NOT NULL
    GROUP BY entity, sess_id
    HAVING {having}
    """


# The main count each analytic needs before it fires. A tuning file can change these.
THRESHOLD_DEFAULTS: dict[str, int] = {
    "HW-CADENCE-001": 12,
    "HW-SPRAY-001": 30,
    "HW-SPRAY-002": 20,
    "HW-SPRAY-003": 25,
    "HW-CRED-001": 8,
    "HW-GUESS-001": 5,
    "HW-LEGACY-001": 2,
    "HW-STORAGE-001": 4,
    "HW-VAULT-001": 2,
    "HW-SPN-002": 5,
}


def cadence_sql(minimum: int = THRESHOLD_DEFAULTS["HW-CADENCE-001"]) -> str:
    return f"""
    WITH {_vouched_ctes()},
    base AS (
        SELECT source_ip AS entity, event_time
        FROM scored
        WHERE source_ip IS NOT NULL AND source_ip <> ''
          AND event_category IN ('web', 'authentication', 'iam', 'cloud')
          AND log_service NOT IN ('dns', 'heartbeat', 'metrics', 'syslog', 'flow')
          AND NOT {_ROUTINE_PLATFORM}
          -- A computer account signing in to the domain at startup runs at machine speed.
          AND coalesce(user_name, '') NOT LIKE '%$'
    ),
    uniq AS (
        SELECT entity, event_time FROM base GROUP BY 1, 2
    ),
    gaps AS (
        SELECT entity, event_time,
               date_diff(
                   'millisecond',
                   lag(event_time) OVER (PARTITION BY entity ORDER BY event_time),
                   event_time
               ) AS gap_ms
        FROM uniq
    )
    SELECT entity,
           time_bucket(INTERVAL '1 minute', event_time) AS bucket,
           count(*) AS n_times,
           min(event_time) AS t0,
           max(event_time) AS t1,
           median(CASE WHEN gap_ms IS NOT NULL THEN gap_ms END) AS med_gap
    FROM gaps
    GROUP BY 1, 2
    HAVING count(*) >= {int(minimum)}
       AND date_diff('second', min(event_time), max(event_time)) BETWEEN 5 AND 60
       AND median(CASE WHEN gap_ms IS NOT NULL THEN gap_ms END) BETWEEN 0 AND 1200
    """


def web_spray_sql(minimum: int = THRESHOLD_DEFAULTS["HW-SPRAY-001"]) -> str:
    return _sessions(
        entity="source_ip",
        table=_SPRAY_EVENTS,
        where="""event_category = 'web'
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND (
            lower(coalesce(url_path, '')) LIKE '%login%'
            OR lower(coalesce(url_path, '')) LIKE '%signin%'
            OR lower(coalesce(url_path, '')) LIKE '%oauth%'
            OR lower(coalesce(url_path, '')) LIKE '%wp-login%'
          )""",
        gap_minutes=10,
        select="entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1",
        having=f"count(*) >= {int(minimum)} AND date_diff('minute', min(event_time), max(event_time)) <= 10",
    )


# Entra's answers that are only given once the password has been accepted: MFA is required
# (50074, 50076), MFA must be set up first (50079), or Conditional Access blocked the
# sign-in (53003), which it evaluates after the first factor.
_PASSWORD_ACCEPTED = "('50074', '50076', '50079', '53003')"
# Every client Entra names except these two speaks a legacy protocol (IMAP, POP, SMTP,
# ActiveSync, "Other clients" and the rest), which cannot answer an MFA prompt.
_MODERN_CLIENTS = "('browser', 'mobile apps and desktop clients')"


def legacy_password_sql(minimum: int = THRESHOLD_DEFAULTS["HW-LEGACY-001"]) -> str:
    """Accounts whose password a legacy client proved right from one address (T1110.003, T1078).

    A browser that is told "MFA required" goes on to answer the prompt, so that result
    is an interrupt and no analytic counts it. A legacy client cannot answer it: the
    attempt ends there, and the caller has learned that the password is valid. `minimum`
    accounts from one address in an episode (gap 15 minutes) is someone testing stolen
    passwords where MFA would not be asked for.

    An account that also signs in successfully from the address at any time in the case
    is left out: that is its owner's network, where an old mail client that broke when
    MFA was turned on keeps retrying. Returns the address, the accounts, the attempts,
    the first and last attempt, and up to five account names.
    """
    floor = int(minimum)
    return f"""
    WITH signins AS (
        SELECT source_ip, user_name, event_time, event_outcome, coalesce(event_code, '') AS code,
               lower(coalesce(json_extract_string(extra, '$.ClientAppUsed'), '')) AS client
        FROM {_SPRAY_EVENTS}
        WHERE log_service = 'signinlogs'
          AND event_time IS NOT NULL
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_name IS NOT NULL AND user_name <> ''
    ),
    at_home AS (
        SELECT DISTINCT source_ip, user_name FROM signins WHERE event_outcome = 'success'
    ),
    proven AS (
        SELECT s.source_ip, s.user_name, s.event_time
        FROM signins s
        WHERE s.event_outcome = 'failure'
          AND s.code IN {_PASSWORD_ACCEPTED}
          AND s.client <> '' AND s.client NOT IN {_MODERN_CLIENTS}
          AND NOT EXISTS (
              SELECT 1 FROM at_home h WHERE h.source_ip = s.source_ip AND h.user_name = s.user_name
          )
    ),
    marked AS (
        SELECT *,
            CASE WHEN lag(event_time) OVER (PARTITION BY source_ip ORDER BY event_time) IS NULL
                   OR date_diff(
                        'minute', lag(event_time) OVER (PARTITION BY source_ip ORDER BY event_time), event_time
                      ) > 15
                 THEN 1 ELSE 0 END AS new_sess
        FROM proven
    ),
    sess AS (
        SELECT *, sum(new_sess) OVER (
            PARTITION BY source_ip ORDER BY event_time ROWS UNBOUNDED PRECEDING
        ) AS sess_id
        FROM marked
    )
    SELECT source_ip AS entity,
           count(DISTINCT user_name) AS accounts,
           count(*) AS n,
           min(event_time) AS t0,
           max(event_time) AS t1,
           list_slice(list_sort(list_distinct(list(user_name))), 1, 5) AS names
    FROM sess
    GROUP BY source_ip, sess_id
    HAVING count(DISTINCT user_name) >= {floor}
    ORDER BY t0, entity
    """


def auth_spray_spread_sql(minimum: int = THRESHOLD_DEFAULTS["HW-SPRAY-003"]) -> str:
    """Failures from one address across several accounts, even when no 15 minute burst hits 20."""
    return _sessions(
        entity="source_ip",
        table=_SPRAY_EVENTS,
        where=f"""event_category = 'authentication'
          AND event_outcome = 'failure'
          AND coalesce(event_code, '') NOT IN {_INTERRUPTS}
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_name IS NOT NULL AND user_name <> ''""",
        gap_minutes=120,
        extra=", user_name",
        select=(
            "entity, count(*) AS n, count(DISTINCT user_name) AS users, min(event_time) AS t0, max(event_time) AS t1"
        ),
        having=f"count(*) >= {int(minimum)} AND count(DISTINCT user_name) >= 3",
    )


def key_vault_sql(minimum: int = THRESHOLD_DEFAULTS["HW-VAULT-001"]) -> str:
    return _sessions(
        entity="source_ip",
        where="""source_ip IS NOT NULL AND source_ip <> ''
          AND (
            lower(coalesce(event_action, '')) LIKE '%secretget%'
            OR lower(coalesce(event_action, '')) LIKE '%secretlist%'
            OR lower(coalesce(event_action, '')) LIKE '%microsoft.keyvault/%secrets%'
          )""",
        gap_minutes=30,
        select="entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1",
        having=f"count(*) >= {int(minimum)}",
    )


def storage_read_sql(minimum: int = THRESHOLD_DEFAULTS["HW-STORAGE-001"]) -> str:
    return _sessions(
        entity="source_ip",
        where="""source_ip IS NOT NULL AND source_ip <> ''
          AND (
            lower(coalesce(event_action, '')) LIKE '%listblobs%'
            OR lower(coalesce(event_action, '')) LIKE '%listcontainers%'
            OR lower(coalesce(event_action, '')) LIKE '%getblob%'
            OR lower(coalesce(event_action, '')) LIKE '%getuserdelegationkey%'
            OR lower(coalesce(event_action, '')) LIKE '%microsoft.storage/%'
          )""",
        gap_minutes=60,
        select="entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1",
        having=f"count(*) >= {int(minimum)}",
    )


def auth_spray_sql(minimum: int = THRESHOLD_DEFAULTS["HW-SPRAY-002"]) -> str:
    return _sessions(
        entity="source_ip",
        table=_SPRAY_EVENTS,
        where=f"""event_category = 'authentication'
          AND event_outcome = 'failure'
          AND coalesce(event_code, '') NOT IN {_INTERRUPTS}
          AND source_ip IS NOT NULL AND source_ip <> ''""",
        gap_minutes=15,
        extra=", user_name",
        select=(
            "entity, count(*) AS n, count(DISTINCT user_name) AS users, min(event_time) AS t0, max(event_time) AS t1"
        ),
        having=f"count(*) >= {int(minimum)} AND date_diff('minute', min(event_time), max(event_time)) <= 60",
    )


# The most accounts that may sign in from an address that is also failing for many others.
# An attacker's address gets into one account, or two; an office's shared address signs
# in dozens while a few of its people mistype.
GUESS_MAX_SIGNED_IN = 2


def password_guess_sql(minimum: int = THRESHOLD_DEFAULTS["HW-GUESS-001"]) -> str:
    """Failed sign-ins from one address that end in a successful one (T1110, T1078).

    Volume says someone is guessing; a success afterwards says a guess worked, and it
    holds at counts far below what the spray analytics need. One row per address and
    episode (gap 15 minutes), in either of two shapes:

    - One account fails `minimum` times in the 10 minutes before it signs in.
    - `minimum` accounts fail and never sign in, and the address then signs in to at most
      GUESS_MAX_SIGNED_IN accounts. The account that got in need not have failed first:
      a stolen password that is right works on the first try.

    Entra sign-in interrupts are not failures, and computer accounts are left out.
    Returns the address, the two counts, the failures, the first failure, the last first
    sign-in, and the account that signed in.
    """
    floor = int(minimum)
    return f"""
    WITH auth AS (
        SELECT source_ip, user_name, event_time, event_outcome
        FROM {_SPRAY_EVENTS}
        WHERE event_category = 'authentication'
          AND event_time IS NOT NULL
          AND event_outcome IN ('success', 'failure')
          AND NOT (event_outcome = 'failure' AND coalesce(event_code, '') IN {_INTERRUPTS})
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_name IS NOT NULL AND user_name <> '' AND user_name NOT LIKE '%$'
    ),
    marked AS (
        SELECT *,
            CASE WHEN lag(event_time) OVER (PARTITION BY source_ip ORDER BY event_time) IS NULL
                   OR date_diff(
                        'minute', lag(event_time) OVER (PARTITION BY source_ip ORDER BY event_time), event_time
                      ) > 15
                 THEN 1 ELSE 0 END AS new_sess
        FROM auth
    ),
    sess AS (
        SELECT *, sum(new_sess) OVER (
            PARTITION BY source_ip ORDER BY event_time ROWS UNBOUNDED PRECEDING
        ) AS sess_id
        FROM marked
    ),
    firsts AS (
        SELECT *, min(CASE WHEN event_outcome = 'success' THEN event_time END) OVER (
            PARTITION BY source_ip, sess_id, user_name
        ) AS first_ok
        FROM sess
    ),
    accounts AS (
        SELECT source_ip, sess_id, user_name, first_ok,
               count(*) FILTER (
                   WHERE event_outcome = 'failure' AND (first_ok IS NULL OR event_time < first_ok)
               ) AS fails,
               count(*) FILTER (
                   WHERE event_outcome = 'failure' AND event_time < first_ok
                     AND event_time >= first_ok - INTERVAL 10 MINUTE
               ) AS fails_close,
               min(event_time) FILTER (WHERE event_outcome = 'failure') AS first_fail
        FROM firsts
        GROUP BY source_ip, sess_id, user_name, first_ok
    ),
    scored AS (
        SELECT *, max(first_ok) OVER (PARTITION BY source_ip, sess_id) AS last_ok
        FROM accounts
    )
    SELECT source_ip AS entity,
           count(*) FILTER (WHERE first_ok IS NULL AND first_fail < last_ok) AS failed_only,
           max(fails_close) AS most_for_one,
           sum(fails) FILTER (WHERE first_fail < last_ok) AS n,
           min(first_fail) AS t0,
           max(first_ok) AS t1,
           arg_max(user_name, fails_close) FILTER (WHERE first_ok IS NOT NULL) AS guessed,
           arg_min(user_name, first_ok) FILTER (WHERE first_ok IS NOT NULL) AS signed_in
    FROM scored
    GROUP BY source_ip, sess_id
    HAVING max(first_ok) IS NOT NULL
       AND (
            max(fails_close) >= {floor}
            OR (
                count(*) FILTER (WHERE first_ok IS NULL AND first_fail < last_ok) >= {floor}
                AND count(*) FILTER (WHERE first_ok IS NOT NULL) <= {GUESS_MAX_SIGNED_IN}
            )
       )
    """


def credential_burst_sql(minimum: int = THRESHOLD_DEFAULTS["HW-CRED-001"]) -> str:
    return _sessions(
        entity="coalesce(nullif(user_name, ''), source_ip)",
        table=f"(WITH {_vouched_ctes()} SELECT * FROM scored) AS scored",
        where=f"{_CRED} AND NOT {_ROUTINE_PLATFORM}",
        gap_minutes=15,
        extra=", source_ip, user_name",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(source_ip) AS source_ip, any_value(user_name) AS user_name""",
        having=f"count(*) >= {int(minimum)}",
    )


def token_reuse_sql() -> str:
    """One secret seen from addresses in more than one network.

    Addresses in one IPv4 /24, or sharing the first four IPv6 groups as written, are one
    network: a service behind a load balancer or a NAT pool rotates through them with the
    same token.
    """
    return _sessions(
        entity="token_hash",
        table="events_deduped",
        where="token_hash IS NOT NULL AND token_hash <> '' AND source_ip IS NOT NULL AND source_ip <> ''",
        gap_minutes=360,
        extra=f", source_ip, user_name, {NETWORK_KEY} AS net",
        select="""entity, count(DISTINCT source_ip) AS ips, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name""",
        having="count(DISTINCT net) >= 2",
    )


def graph_sql() -> str:
    return """
    SELECT coalesce(nullif(user_name, ''), nullif(source_ip, ''), 'unknown') AS entity,
           count(*) AS n,
           min(event_time) AS t0,
           max(event_time) AS t1,
           any_value(user_name) AS user_name,
           any_value(source_ip) AS source_ip,
           any_value(url_path) AS url_path,
           any_value(event_id) AS event_id
    FROM events_deduped
    WHERE log_service = 'graph'
      AND (
        lower(coalesce(url_path, '')) LIKE '%/directoryroles%'
        OR lower(coalesce(url_path, '')) LIKE '%/rolemanagement/%'
        OR lower(coalesce(url_path, '')) LIKE '%oauth2permissiongrant%'
        OR lower(coalesce(url_path, '')) LIKE '%/approleassignments%'
        OR lower(coalesce(url_path, '')) LIKE '%addpassword%'
        OR lower(coalesce(event_action, '')) LIKE '%directory role%'
      )
      AND upper(coalesce(http_method, '')) IN ('POST', 'PATCH', 'PUT', 'DELETE', '')
    GROUP BY 1
    """


def service_principal_web_sql() -> str:
    """Successful service-principal sign-in from an address that made a web request within six hours."""
    return """
    WITH web AS (
        SELECT source_ip,
               min(event_time) AS t0,
               max(event_time) AS t1
        FROM events_deduped
        WHERE event_category = 'web'
          AND source_ip IS NOT NULL AND source_ip <> ''
        GROUP BY 1
    ),
    sp AS (
        SELECT source_ip,
               min(event_time) AS t0,
               max(event_time) AS t1,
               count(*) AS n,
               any_value(user_name) AS user_name,
               arg_min(event_id, event_time) AS event_id
        FROM events_deduped
        WHERE event_category = 'authentication'
          AND event_outcome = 'success'
          AND lower(coalesce(event_action, '')) = 'service principal sign-in'
          AND source_ip IS NOT NULL AND source_ip <> ''
        GROUP BY 1
    )
    SELECT sp.source_ip, sp.user_name, sp.t0, sp.t1, sp.n, sp.event_id
    FROM sp
    JOIN web ON web.source_ip = sp.source_ip
    WHERE sp.t0 >= web.t0
      AND sp.t0 <= web.t1 + INTERVAL '6 hours'
    """


def foothold_sql() -> str:
    return f"""
    WITH web AS (
        SELECT source_ip,
               min(event_time) AS t0,
               max(event_time) AS t1,
               count(*) AS n
        FROM events_deduped
        WHERE event_category = 'web'
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND ({_SUSPICIOUS_WEB} OR lower(coalesce(url_path, '')) LIKE '%login%')
        GROUP BY 1
    ),
    auth AS (
        SELECT user_name, source_ip, min(event_time) AS t
        FROM events_deduped
        WHERE event_category = 'authentication'
          AND event_outcome = 'success'
          AND user_name IS NOT NULL AND user_name <> ''
          AND source_ip IS NOT NULL AND source_ip <> ''
        GROUP BY 1, 2
    ),
    priv AS (
        SELECT event_id, event_time, user_name, source_ip, event_action, target_resource
        FROM events_deduped
        WHERE {_PRIV}
          AND event_outcome IN ('success', 'unknown')
    )
    SELECT DISTINCT
        priv.event_id,
        priv.event_time,
        priv.user_name,
        priv.source_ip AS priv_ip,
        priv.event_action,
        priv.target_resource,
        web.source_ip AS web_ip,
        web.t0 AS web_t0
    FROM priv
    JOIN web ON priv.event_time >= web.t0
            AND priv.event_time <= web.t1 + INTERVAL '12 hours'
    LEFT JOIN auth ON auth.user_name = priv.user_name AND auth.source_ip = web.source_ip
    WHERE priv.source_ip = web.source_ip
       OR (auth.user_name IS NOT NULL AND auth.t <= priv.event_time)
    """


def chain_sql() -> str:
    """Ordered attack stages for one entity within a session (gap 45 minutes).

    AWS, Google Cloud, Okta and Google Workspace events are keyed by person or workload (an SSO
    session joins the person's other accounts) and classed by the exact operation list in
    stages.py. For those sources the session counts only when at least one of its events
    came from a network the identity is not vouched for, so an administrator's routine
    work from their usual address does not read as an attack. Other sources keep the
    marker classes and are always eligible.
    """
    return f"""
    WITH {_vouched_ctes()},
    marked AS (
        SELECT
            CASE WHEN e.log_product IN {PLATFORM_SOURCES} THEN e.person
                 ELSE coalesce(nullif(e.user_name, ''), nullif(e.source_ip, ''), e.host_name) END AS entity,
            CASE
                WHEN e.log_product IN {PLATFORM_SOURCES} AND e.person IS NOT NULL THEN 'user'
                WHEN nullif(e.user_name, '') IS NOT NULL THEN 'user'
                WHEN nullif(e.source_ip, '') IS NOT NULL THEN 'ip'
                ELSE 'host'
            END AS entity_type,
            e.event_time,
            e.class,
            e.log_product NOT IN {PLATFORM_SOURCES} OR NOT e.vouched AS unvouched,
            CASE WHEN e.log_product IN {PLATFORM_SOURCES} AND NOT e.vouched THEN nullif(e.source_ip, '') END AS new_ip
        FROM scored e
    ),
    kept AS (
        SELECT * FROM marked WHERE entity IS NOT NULL AND class IS NOT NULL
    ),
    ordered AS (
        SELECT entity, entity_type, event_time, class, unvouched, new_ip,
               CASE
                   WHEN date_diff(
                       'minute',
                       lag(event_time) OVER (PARTITION BY entity, entity_type ORDER BY event_time),
                       event_time
                   ) > 45
                   OR lag(event_time) OVER (PARTITION BY entity, entity_type ORDER BY event_time) IS NULL
                   THEN 1 ELSE 0
               END AS new_session
        FROM kept
    ),
    sess AS (
        SELECT entity, entity_type, event_time, class, unvouched, new_ip,
               sum(new_session) OVER (PARTITION BY entity, entity_type ORDER BY event_time) AS sess_id
        FROM ordered
    ),
    firsts AS (
        SELECT entity, entity_type, sess_id, class, min(event_time) AS t0, max(event_time) AS t1,
               bool_or(unvouched) AS unvouched, min(new_ip) AS new_ip
        FROM sess
        GROUP BY 1, 2, 3, 4
    )
    SELECT entity, entity_type, sess_id,
           string_agg(class, '>' ORDER BY t0) AS seq,
           min(t0) AS t0,
           max(t1) AS t1,
           count(*) AS classes,
           min(new_ip) AS new_ip
    FROM firsts
    GROUP BY 1, 2, 3
    HAVING count(*) >= 2 AND bool_or(unvouched)
    """


def certificate_issued_sql() -> str:
    """Certificate issued to an account other than the requester."""
    return """
    SELECT
        event_id,
        event_time,
        user_name,
        target_user_name,
        host_name,
        source_ip
    FROM events_deduped
    WHERE event_code = '4887'
      AND user_name IS NOT NULL AND user_name <> ''
      AND target_user_name IS NOT NULL AND target_user_name <> ''
      AND lower(user_name) <> lower(target_user_name)
    """


def ca_policy_weakened_sql() -> str:
    """An enabled Conditional Access policy updated so that it protects less (T1556.009).

    Ingest compares the policy before and after the update and writes what was removed
    to extra.PolicyWeakened (see ingest/capolicy.py), so one record is enough.
    """
    return """
    SELECT
        event_id,
        event_time,
        user_name,
        source_ip,
        target_user_name,
        json_extract_string(extra, '$.PolicyWeakened') AS weakened,
        coalesce(json_extract_string(extra, '$.PolicyWeakenedKinds'), '') AS kinds
    FROM events_deduped
    WHERE json_extract_string(extra, '$.PolicyWeakened') IS NOT NULL
      AND coalesce(event_outcome, 'success') <> 'failure'
    """


def vendor_sql() -> str:
    """Import vendor alerts that name a rule. Untitled medium rows roll up per dataset per day.

    High and critical rows without a rule name stay as their own alerts, grouped when they
    repeat within 15 minutes. A message alone is not enough to create a medium alert.
    """
    return """
    WITH base AS (
        SELECT
            event_id,
            event_time,
            nullif(rule_name, '') AS rule_name,
            coalesce(nullif(lower(severity), ''), 'medium') AS severity,
            user_name,
            source_ip,
            host_name,
            event_dataset,
            mitre,
            nullif(left(message, 160), '') AS message
        FROM events_deduped
        WHERE event_kind = 'alert'
    ),
    titled AS (
        SELECT
            *,
            coalesce(rule_name, message, event_dataset) AS title
        FROM base
        WHERE rule_name IS NOT NULL OR severity IN ('high', 'critical')
    ),
    titled_lag AS (
        SELECT
            *,
            lag(event_time) OVER (
                PARTITION BY event_dataset, title ORDER BY event_time
            ) AS prev_time
        FROM titled
    ),
    titled_marked AS (
        SELECT
            *,
            CASE
                WHEN prev_time IS NULL OR date_diff('minute', prev_time, event_time) > 15 THEN 1
                ELSE 0
            END AS new_grp
        FROM titled_lag
    ),
    titled_sess AS (
        SELECT
            *,
            sum(new_grp) OVER (
                PARTITION BY event_dataset, title ORDER BY event_time
            ) AS grp
        FROM titled_marked
    ),
    titled_out AS (
        SELECT
            arg_min(event_id, event_time) AS event_id,
            min(event_time) AS t0,
            max(event_time) AS t1,
            title,
            any_value(severity) AS severity,
            any_value(user_name) AS user_name,
            any_value(source_ip) AS source_ip,
            any_value(host_name) AS host_name,
            event_dataset,
            any_value(mitre) AS mitre,
            count(*) AS n
        FROM titled_sess
        GROUP BY event_dataset, title, grp
    ),
    daily AS (
        SELECT
            arg_min(event_id, event_time) AS event_id,
            min(event_time) AS t0,
            max(event_time) AS t1,
            'Imported alerts from ' || coalesce(event_dataset, 'unknown') AS title,
            'info' AS severity,
            any_value(user_name) AS user_name,
            any_value(source_ip) AS source_ip,
            any_value(host_name) AS host_name,
            event_dataset,
            any_value(mitre) AS mitre,
            count(*) AS n
        FROM base
        WHERE rule_name IS NULL AND severity NOT IN ('high', 'critical')
        GROUP BY event_dataset, date_trunc('day', event_time)
    )
    SELECT * FROM titled_out
    UNION ALL
    SELECT * FROM daily
    """


# Each query returns: entity, n, t0, t1, user_name, source_ip, host_name, detail.


def kerberoast_sql() -> str:
    """Service tickets for many distinct services from one account (T1558.003).

    RC4 tickets are what most roasting tools ask for, so five services is enough. AES
    tickets are what every client asks for, so AES requests count only for services the
    account does not ask for on other days: five such services in one session. An account
    that asks for the same services every morning is routine, not roasting. When the case
    holds fewer than 3 days of ticket records there is no routine to compare against, and
    it takes ten distinct services instead.
    """
    tickets = """(
        WITH t AS (
            SELECT event_time, user_name, service_name, source_ip, host_name, extra,
                CAST(event_time AS DATE) AS day
            FROM events_deduped
            WHERE event_code = '4769'
              AND event_outcome = 'success'
              AND user_name IS NOT NULL AND user_name <> ''
              AND service_name IS NOT NULL AND service_name <> ''
              AND NOT ends_with(service_name, '$')
              AND lower(service_name) NOT LIKE 'krbtgt%'
        ),
        r AS (SELECT user_name, service_name, count(DISTINCT day) AS days FROM t GROUP BY ALL)
        SELECT t.*, r.days, (SELECT count(DISTINCT day) FROM t) AS case_days
        FROM t JOIN r USING (user_name, service_name)
    ) AS tickets"""
    return _sessions(
        entity="user_name",
        table=tickets,
        where="TRUE",
        gap_minutes=10,
        extra=""", service_name, source_ip, host_name, days < 3 AS unusual, case_days,
            json_extract_string(extra, '$.TicketEncryptionType') IN ('0x17', '0x18') AS rc4""",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               entity AS user_name, any_value(source_ip) AS source_ip, any_value(host_name) AS host_name,
               count(DISTINCT service_name) || ' services, '
                 || count(DISTINCT service_name) FILTER (WHERE unusual) || ' not requested on other days, '
                 || count(DISTINCT service_name) FILTER (WHERE rc4) || ' with RC4 tickets' AS detail""",
        having="""count(DISTINCT service_name) FILTER (WHERE rc4) >= 5
               OR (max(case_days) >= 3 AND count(DISTINCT service_name) FILTER (WHERE unusual) >= 5)
               OR (max(case_days) < 3 AND count(DISTINCT service_name) >= 10)""",
    )


def kerberoast_rc4_sql() -> str:
    """RC4 service tickets for one to four user-run services from one account (T1558.003).

    Tools that roast one account at a time, or a short list, stay under HW-KERB-001's
    five services. Clients that support AES never ask for RC4 on their own, so an RC4
    ticket for a service run by a user account is worth a look. A legacy service that
    only speaks RC4 gets such tickets from many accounts; services that 5 or more
    accounts requested RC4 tickets for in the case are left out. Computer accounts on
    either side are left out: they are not roasting targets and old hosts still use RC4.
    """
    tickets = """(
        WITH t AS (
            SELECT event_time, user_name, service_name, source_ip, host_name
            FROM events_deduped
            WHERE event_code = '4769'
              AND event_outcome = 'success'
              AND json_extract_string(extra, '$.TicketEncryptionType') IN ('0x17', '0x18')
              AND user_name IS NOT NULL AND user_name <> '' AND NOT ends_with(user_name, '$')
              AND service_name IS NOT NULL AND service_name <> ''
              AND NOT ends_with(service_name, '$')
              AND lower(service_name) NOT LIKE 'krbtgt%'
        ),
        shared AS (
            SELECT lower(service_name) AS service FROM t
            GROUP BY 1 HAVING count(DISTINCT lower(user_name)) >= 5
        )
        SELECT * FROM t WHERE lower(service_name) NOT IN (SELECT service FROM shared)
    ) AS tickets"""
    return _sessions(
        entity="user_name",
        table=tickets,
        where="TRUE",
        gap_minutes=10,
        extra=", service_name, source_ip, host_name",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               entity AS user_name, any_value(source_ip) AS source_ip, any_value(host_name) AS host_name,
               'RC4 tickets for ' || array_to_string(list_sort(list(DISTINCT service_name)), ', ') AS detail""",
        having="count(DISTINCT lower(service_name)) BETWEEN 1 AND 4",
    )


# User agents that name a tool built for attacking Entra ID and Azure. Kept to names whose
# default user agent is documented, so a match is a strong signal on its own.
ATTACK_TOOL_AGENTS = ("azurehound",)


def tool_user_agent_sql() -> str:
    """Requests whose user agent names an Azure attack tool (T1087.004), one row per session.

    The entity is the user when the log names one and the source address otherwise,
    because Graph activity logs often carry only the calling application.
    """
    pattern = "|".join(ATTACK_TOOL_AGENTS)
    return _sessions(
        entity="coalesce(nullif(user_name, ''), source_ip)",
        table="events_deduped",
        where=f"""user_agent IS NOT NULL
          AND regexp_matches(lower(user_agent), '({pattern})')
          AND coalesce(nullif(user_name, ''), source_ip) IS NOT NULL""",
        gap_minutes=60,
        extra=", user_name, source_ip, lower(user_agent) AS agent",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'user agent ' || any_value(agent) AS detail""",
        having="count(*) >= 1",
    )


def device_code_sql() -> str:
    """Successful sign-ins through the device code flow (T1528), one row per user session.

    Device code phishing hands the attacker a token after the user types a code on the
    real Microsoft page, so the sign-in itself looks normal apart from its protocol.
    Administrators using command line tools sign in this way too, so this is medium.
    """
    return _sessions(
        entity="user_name",
        table="events_deduped",
        where="""event_category = 'authentication' AND event_outcome = 'success'
          AND lower(json_extract_string(extra, '$.AuthenticationProtocol')) = 'devicecode'
          AND user_name IS NOT NULL AND user_name <> ''""",
        gap_minutes=60,
        extra=", source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               entity AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'device code sign-in from ' || coalesce(any_value(source_ip), 'an unknown address') AS detail""",
        having="count(*) >= 1",
    )


def owner_added_sql() -> str:
    """Someone made another account an owner of an application or service principal.

    An owner can add credentials to the application and sign in as it, so this is a
    quiet way to keep access (T1098). Creating an application makes its creator the
    owner and logs the same operation, so an account adding itself is not reported.
    """
    return _sessions(
        entity="lower(user_name)",
        table="events_deduped",
        where="""log_service = 'auditlogs'
          AND regexp_matches(lower(event_action), '^add owner to (application|service principal)')
          AND coalesce(event_outcome, 'success') <> 'failure'
          AND user_name IS NOT NULL AND user_name <> ''
          AND target_user_name IS NOT NULL AND target_user_name <> ''
          AND lower(split_part(user_name, '@', 1)) <> lower(split_part(target_user_name, '@', 1))""",
        gap_minutes=60,
        extra=", user_name, target_user_name, target_resource, source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'made ' || string_agg(DISTINCT target_user_name, ', ' ORDER BY target_user_name)
               || ' owner of ' || count(DISTINCT coalesce(target_resource, '?')) || ' application(s)' AS detail""",
        having="count(*) >= 1",
    )


def source_anchor_sql() -> str:
    """A user's on-premises anchor (immutableId) was changed in the cloud.

    Setting the anchor lets a forged federation token sign in as that user (T1098).
    The directory sync account sets it as part of normal sync, so changes made by sync
    accounts are not reported.
    """
    return _sessions(
        entity="lower(user_name)",
        table="events_deduped",
        where="""log_service = 'auditlogs'
          AND lower(event_action) LIKE 'update user%'
          AND coalesce(event_outcome, 'success') <> 'failure'
          AND json_extract_string(extra, '$.ModifiedProperties') ILIKE '%SourceAnchor%'
          AND user_name IS NOT NULL AND user_name <> ''
          AND NOT regexp_matches(
            lower(user_name), '^(sync_|adtoaadsyncserviceaccount|on-premises directory synchronization)'
          )
          AND lower(user_name) NOT LIKE '%connect%sync%'""",
        gap_minutes=60,
        extra=", user_name, target_user_name, source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'changed the on-premises anchor of '
               || coalesce(string_agg(DISTINCT target_user_name, ', ' ORDER BY target_user_name), 'a user')
               AS detail""",
        having="count(*) >= 1",
    )


def mailbox_sweep_sql() -> str:
    """One application read mail in five or more mailboxes within an hour (T1114.002).

    An application with access to every mailbox can read them all through Graph or EWS.
    Backup, archiving and eDiscovery tools do this too, so this is medium and names the
    application so it can be allowed.
    """
    return _sessions(
        entity="json_extract_string(extra, '$.AppId')",
        table="events_deduped",
        where="""lower(event_action) = 'mailitemsaccessed'
          AND json_extract_string(extra, '$.AppId') IS NOT NULL
          AND target_user_name IS NOT NULL AND target_user_name <> ''""",
        gap_minutes=60,
        extra=", user_name, target_user_name, source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'application ' || entity || ' read mail in '
               || count(DISTINCT lower(target_user_name)) || ' mailboxes' AS detail""",
        having="count(DISTINCT lower(target_user_name)) >= 5",
    )


def service_principal_burst_sql(minimum: int = THRESHOLD_DEFAULTS["HW-SPN-002"]) -> str:
    """One account or application created many service principals in a short burst (T1136.003).

    Attackers who control an account register several applications at once to hold more
    than one way back in. Deployment pipelines do this too, so run.py reports a burst by
    an application one level lower than a burst by a person.
    """
    return _sessions(
        entity="lower(user_name)",
        table="events_deduped",
        where="""log_service = 'auditlogs'
          AND regexp_matches(lower(event_action), '^add service principal\\.?$')
          AND coalesce(event_outcome, 'success') <> 'failure'
          AND user_name IS NOT NULL AND user_name <> ''
          AND target_user_name IS NOT NULL AND target_user_name <> ''""",
        gap_minutes=10,
        extra=", user_name, target_user_name, source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'created ' || count(DISTINCT lower(target_user_name)) || ' service principals: '
               || array_to_string(list_slice(list_sort(list(DISTINCT target_user_name)), 1, 8), ', ') AS detail""",
        having=f"count(DISTINCT lower(target_user_name)) >= {int(minimum)}",
    )


def alternating_address_sql() -> str:
    """Sign-ins for one user that switch to another network and back within 10 minutes.

    A stolen session cookie or token used from the attacker's machine while the user keeps
    working gives sign-ins from two places in turn (T1550.004, T1185). A person who changes
    networks moves once and stays. Addresses are compared by network (IPv4 /16, the first
    three groups of IPv6) and only within one address family, so dual-stack clients and
    moves inside one provider's range do not count. Private addresses are left out. When
    the user signed in successfully from both networks on 2 or more earlier days of the
    case, the pair is taken as routine, such as a split-tunnel VPN. MFA interrupts count as
    sign-in activity for the first network, because the user's own sign-in often stops at
    MFA while the attacker's replayed token succeeds.
    """
    net = """CASE WHEN contains(source_ip, ':')
                THEN lower(array_to_string(list_slice(string_split(source_ip, ':'), 1, 3), ':'))
                ELSE array_to_string(list_slice(string_split(source_ip, '.'), 1, 2), '.') END"""
    return f"""
    WITH s AS (
        SELECT lower(user_name) AS u, user_name, source_ip, event_time,
            event_outcome = 'success' AS ok,
            contains(source_ip, ':') AS v6,
            {net} AS net
        FROM events_deduped
        WHERE log_service = 'signinlogs' AND event_category = 'authentication'
          AND event_time IS NOT NULL
          AND user_name IS NOT NULL AND user_name <> ''
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND NOT regexp_matches(lower(source_ip), '{_PRIVATE_IP}')
          AND (event_outcome = 'success' OR coalesce(event_code, '') IN {_INTERRUPTS})
    ),
    marked AS (
        SELECT *, CASE WHEN net IS DISTINCT FROM lag(net) OVER w THEN 1 ELSE 0 END AS new_run
        FROM s WINDOW w AS (PARTITION BY u, v6 ORDER BY event_time, source_ip)
    ),
    numbered AS (
        SELECT *, sum(new_run) OVER (PARTITION BY u, v6 ORDER BY event_time, source_ip
                                     ROWS UNBOUNDED PRECEDING) AS run_id
        FROM marked
    ),
    runs AS (
        SELECT u, v6, run_id, any_value(user_name) AS user_name, net, min(event_time) AS t0,
            max(event_time) AS t1, bool_or(ok) AS ok, min(source_ip) AS ip
        FROM numbered GROUP BY u, v6, run_id, net
    ),
    triples AS (
        SELECT * FROM (
            SELECT u, user_name, net, t0, t1, ip,
                lead(net, 1) OVER w AS net2, lead(ok, 1) OVER w AS ok2, lead(ip, 1) OVER w AS ip2,
                lead(net, 2) OVER w AS net3, lead(ok, 2) OVER w AS ok3, lead(t0, 2) OVER w AS t3
            FROM runs WINDOW w AS (PARTITION BY u, v6 ORDER BY run_id)
        )
        WHERE net3 = net AND ok2 AND ok3 AND date_diff('second', t1, t3) <= 600
    ),
    days AS (
        SELECT lower(user_name) AS u, {net} AS net, CAST(event_time AS DATE) AS day
        FROM events_deduped
        WHERE log_service = 'signinlogs' AND event_outcome = 'success'
          AND user_name IS NOT NULL AND source_ip IS NOT NULL AND source_ip <> ''
        GROUP BY ALL
    ),
    judged AS (
        SELECT t.*,
            (SELECT count(*) FROM days d WHERE d.u = t.u AND d.net = t.net AND d.day < CAST(t.t0 AS DATE)) >= 2
              AND (SELECT count(*) FROM days d WHERE d.u = t.u AND d.net = t.net2 AND d.day < CAST(t.t0 AS DATE)) >= 2
              AS routine
        FROM triples t
    ),
    kept AS (
        SELECT *, CASE WHEN lag(t3) OVER (PARTITION BY u ORDER BY t0) IS NULL
                         OR date_diff('minute', lag(t3) OVER (PARTITION BY u ORDER BY t0), t0) > 60
                       THEN 1 ELSE 0 END AS new_sess
        FROM judged WHERE NOT routine
    ),
    grouped AS (
        SELECT *, sum(new_sess) OVER (PARTITION BY u ORDER BY t0 ROWS UNBOUNDED PRECEDING) AS sess_id FROM kept
    )
    SELECT u AS entity, count(*) AS n, min(t0) AS t0, max(t3) AS t1, any_value(user_name) AS user_name,
        list(DISTINCT ip ORDER BY ip) || list(DISTINCT ip2 ORDER BY ip2) AS ips
    FROM grouped
    GROUP BY u, sess_id
    """


_OS_FAMILY = """CASE
    WHEN lower(user_agent) LIKE '%windows phone%' THEN 'windows phone'
    WHEN lower(user_agent) LIKE '%android%' THEN 'android'
    WHEN lower(user_agent) LIKE '%iphone%' OR lower(user_agent) LIKE '%ipad%' THEN 'ios'
    WHEN lower(user_agent) LIKE '%windows%' THEN 'windows'
    WHEN lower(user_agent) LIKE '%mac os x%' OR lower(user_agent) LIKE '%macintosh%' THEN 'macos'
    WHEN lower(user_agent) LIKE '%cros%' THEN 'chromeos'
    WHEN lower(user_agent) LIKE '%linux%' THEN 'linux'
END"""


def user_agent_rotation_sql() -> str:
    """One user from one address presenting 4 or more operating systems within 10 minutes.

    Tools such as MFASweep try each client type in turn to find one that conditional
    access does not cover (T1078.004). A person moving between a phone and a laptop
    shows two or three families, and not from one address within minutes.
    """
    return _sessions(
        entity="lower(user_name) || '|' || source_ip",
        table="events_deduped",
        where="""event_category = 'authentication'
          AND user_name IS NOT NULL AND user_name <> '' AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_agent IS NOT NULL""",
        gap_minutes=10,
        extra=f", user_name, source_ip, {_OS_FAMILY} AS os",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               count(DISTINCT os)::VARCHAR || ' operating systems in user agents: '
                 || array_to_string(list_sort(list(DISTINCT os) FILTER (WHERE os IS NOT NULL)), ', ') AS detail""",
        having="count(DISTINCT os) >= 4 AND date_diff('minute', min(event_time), max(event_time)) <= 10",
    )


# A failed second factor: Entra result codes for a denied or unanswered MFA prompt, an
# Okta factor that failed, an AWS console sign-in that failed after MFA was used, and a
# Google Workspace sign-in that failed after a second step
# (any challenge method other than the password) was asked for.
_MFA_FAILURE = """event_code IN ('500121', '50158')
          OR (log_product = 'okta' AND event_action = 'user.authentication.auth_via_mfa'
              AND event_outcome = 'failure')
          OR (log_product = 'aws' AND event_action = 'ConsoleLogin' AND event_outcome = 'failure'
              AND lower(coalesce(json_extract_string(extra, '$.MFAUsed'), '')) = 'yes')
          OR (log_product = 'google_workspace' AND event_action = 'login_failure'
              AND regexp_matches(coalesce(json_extract_string(extra, '$.login_challenge_method'), ''),
                                 '(idv|phone|totp|security_key|google_prompt|backup_code|two_factor|sms)'))"""


def mfa_fatigue_sql() -> str:
    """Repeated MFA denials or timeouts for one user (T1621).

    Four failures alone are enough. Three are enough when the user signs in from any
    address within ten minutes and the failures came from an address the user had never
    signed in from before. That is the push that got through, wherever the attacker's
    session ended up. A user who misses prompts at home or at the office and then signs
    in, from there or from a phone, fails from an address they already use.
    """
    failures = _sessions(
        entity="user_name",
        table="events_deduped",
        where=f"""event_category = 'authentication'
          AND ({_MFA_FAILURE})
          AND user_name IS NOT NULL AND user_name <> ''""",
        gap_minutes=20,
        extra=", source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               entity AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               list(DISTINCT source_ip) FILTER (WHERE source_ip IS NOT NULL AND source_ip <> '') AS ips""",
        having="count(*) >= 3",
    )
    return f"""
    WITH f AS ({failures}),
    ok AS (
        SELECT user_name, source_ip, event_time FROM events_deduped
        WHERE event_category = 'authentication' AND event_outcome = 'success'
          AND user_name IS NOT NULL AND user_name <> ''
    ),
    approved AS (
        SELECT f.entity, f.t0, min(ok.event_time) AS approved_at
        FROM f JOIN ok
          ON ok.user_name = f.user_name
         AND ok.event_time > f.t1
         AND ok.event_time <= f.t1 + INTERVAL 10 MINUTE
        GROUP BY ALL
    ),
    new_address AS (
        SELECT f.entity, f.t0
        FROM f, unnest(f.ips) AS u(ip)
        WHERE NOT EXISTS (
            SELECT 1 FROM ok
            WHERE ok.user_name = f.user_name AND ok.source_ip = u.ip AND ok.event_time < f.t0
        )
        GROUP BY ALL
    )
    SELECT f.entity, f.n, f.t0, coalesce(a.approved_at, f.t1) AS t1, f.user_name, f.source_ip, f.host_name,
        f.n || ' MFA failures'
          || CASE WHEN a.approved_at IS NOT NULL AND na.entity IS NOT NULL
                  THEN ' from a new address, then a sign-in' ELSE '' END AS detail
    FROM f
    LEFT JOIN approved a ON a.entity = f.entity AND a.t0 = f.t0
    LEFT JOIN new_address na ON na.entity = f.entity AND na.t0 = f.t0
    WHERE f.n >= 4 OR (a.approved_at IS NOT NULL AND na.entity IS NOT NULL)
    """


def slow_spray_sql() -> str:
    """An address that only ever fails, against many accounts, at any pace (T1110.003)."""
    return f"""
    WITH good AS (
        SELECT DISTINCT source_ip FROM events
        WHERE event_category = 'authentication' AND event_outcome = 'success'
          AND source_ip IS NOT NULL AND source_ip <> ''
    ),
    s AS ({
        _sessions(
            entity="source_ip",
            table=_SPRAY_EVENTS,
            where=f"""event_category = 'authentication'
          AND event_outcome = 'failure'
          AND coalesce(event_code, '') NOT IN {_INTERRUPTS}
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_name IS NOT NULL AND user_name <> ''""",
            gap_minutes=60,
            extra=", user_name",
            select='''entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               NULL AS user_name, entity AS source_ip, NULL AS host_name,
               count(DISTINCT user_name) || ' accounts failed, no success from this address' AS detail''',
            having="count(DISTINCT user_name) >= 10",
        )
    })
    SELECT s.* FROM s LEFT JOIN good ON good.source_ip = s.entity
    WHERE good.source_ip IS NULL
    """


_GRAPH_ROOT = "lower(regexp_extract(url_path, '(?:v1\\.0|beta)/([A-Za-z]+)', 1))"


_GRAPH_DIRECTORY = f"""log_service = 'graph'
          AND upper(coalesce(http_method, 'GET')) = 'GET'
          AND {_GRAPH_ROOT} IN ('users', 'groups', 'serviceprincipals', 'applications',
                                'directoryroles', 'rolemanagement', 'devices', 'domains',
                                'organization', 'sites', 'policies')"""


def graph_enumeration_sql() -> str:
    """Broad read-only directory enumeration by one identity at any pace (T1087.004).

    Either four object types, or two types read 200 times. A smaller read of two types,
    50 requests or more, counts when the identity has never read the directory on an
    earlier day of the case and the address is not established. Most people only ever
    read their own profile, so a first look at users and groups from an unfamiliar place
    is what a stolen token being put to work looks like. The identity must have used Graph
    on an earlier day, so the first day of a case is not judged without a history. The
    established column says
    whether the address had successful sign-ins on two earlier days, which an admin
    export from the office does and a stolen token used from elsewhere usually does not.
    """
    identity = "coalesce(nullif(user_id, ''), nullif(user_name, ''))"
    sessions = _sessions(
        entity=f"coalesce({identity}, source_ip) || '|' || coalesce(source_ip, '')",
        table="events_deduped",
        where=_GRAPH_DIRECTORY,
        gap_minutes=10,
        extra=f", user_name, source_ip, {_GRAPH_ROOT} AS root, {identity} AS identity",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               count(DISTINCT root) || ' directory object types read' AS detail,
               any_value(identity) AS identity,
               (count(*) >= 100 AND count(DISTINCT root) >= 4)
                 OR (count(*) >= 200 AND count(DISTINCT root) >= 2) AS broad""",
        having="count(*) >= 50 AND count(DISTINCT root) >= 2",
    )
    return f"""
    WITH s AS ({sessions}),
    seen AS (
        SELECT source_ip, CAST(event_time AS DATE) AS day FROM events
        WHERE event_category = 'authentication' AND event_outcome = 'success'
          AND source_ip IS NOT NULL AND source_ip <> ''
        GROUP BY ALL
    ),
    active AS (
        SELECT {identity} AS identity, CAST(event_time AS DATE) AS day,
            bool_or({_GRAPH_DIRECTORY}) AS directory
        FROM events_deduped
        WHERE log_service = 'graph' AND {identity} IS NOT NULL
        GROUP BY ALL
    ),
    flagged AS (
        SELECT s.*,
            (SELECT count(*) FROM seen WHERE seen.source_ip = s.source_ip AND seen.day < CAST(s.t0 AS DATE)) >= 2
                AS established,
            s.identity IS NOT NULL
              AND EXISTS (SELECT 1 FROM active a WHERE a.identity = s.identity AND a.day < CAST(s.t0 AS DATE))
              AND NOT EXISTS (
                  SELECT 1 FROM active a
                  WHERE a.identity = s.identity AND a.day < CAST(s.t0 AS DATE) AND a.directory
              ) AS first_reader
        FROM s
    )
    SELECT entity, n, t0, t1, user_name, source_ip, host_name,
        CASE WHEN broad THEN detail ELSE detail || ', first directory reads by this identity' END AS detail,
        established
    FROM flagged
    WHERE broad OR (first_reader AND NOT established)
    """


def distributed_spray_sql() -> str:
    """One spray split across many public addresses, each trying a few accounts (T1110.003).

    Only addresses that never sign in successfully count. A failure is kept when its
    address failed for at least 3 accounts in the same episode, or when the account did
    not sign in interactively anywhere in the next 10 minutes. A person who mistypes
    tries again within minutes; a spray victim does not know a guess was made, so a spray
    that uses each address only once or twice still shows. Private addresses are left to
    the per-address analytics.
    """
    return f"""
    WITH good AS (
        SELECT DISTINCT source_ip FROM events
        WHERE event_category = 'authentication' AND event_outcome = 'success'
          AND source_ip IS NOT NULL AND source_ip <> ''
    ),
    f AS (
        SELECT event_time, user_name, source_ip
        FROM {_SPRAY_EVENTS}
        WHERE event_category = 'authentication'
          AND event_outcome = 'failure'
          AND coalesce(event_code, '') NOT IN {_INTERRUPTS}
          AND event_time IS NOT NULL
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_name IS NOT NULL AND user_name <> ''
          AND NOT regexp_matches(lower(source_ip), '{_PRIVATE_IP}')
          AND source_ip NOT IN (SELECT source_ip FROM good)
    ),
    marked AS (
        SELECT *,
            CASE WHEN lag(event_time) OVER (ORDER BY event_time) IS NULL
                   OR date_diff('minute', lag(event_time) OVER (ORDER BY event_time), event_time) > 30
                 THEN 1 ELSE 0 END AS new_sess
        FROM f
    ),
    sess AS (
        SELECT *, sum(new_sess) OVER (ORDER BY event_time ROWS UNBOUNDED PRECEDING) AS sess_id FROM marked
    ),
    per_address AS (
        SELECT sess_id, source_ip FROM sess GROUP BY ALL HAVING count(DISTINCT user_name) >= 3
    ),
    interactive AS (
        SELECT user_name, event_time FROM events_deduped
        WHERE log_service = 'signinlogs'
          AND event_outcome = 'success'
          AND user_name IS NOT NULL AND user_name <> ''
          AND NOT regexp_matches(lower(coalesce(event_dataset, '')),
                                 'noninteractive|serviceprincipal|managedidentity')
    ),
    kept AS (
        SELECT sess.* FROM sess
        LEFT JOIN per_address p USING (sess_id, source_ip)
        WHERE p.source_ip IS NOT NULL
           OR NOT EXISTS (
               SELECT 1 FROM interactive i
               WHERE i.user_name = sess.user_name
                 AND i.event_time > sess.event_time
                 AND i.event_time <= sess.event_time + INTERVAL 10 MINUTE
           )
    )
    SELECT count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
        count(DISTINCT user_name) AS users, count(DISTINCT source_ip) AS addresses,
        list(DISTINCT source_ip ORDER BY source_ip) AS ips
    FROM kept
    GROUP BY sess_id
    HAVING count(DISTINCT user_name) >= 20
       AND count(DISTINCT source_ip) >= 5
       AND count(*) <= 3 * count(DISTINCT user_name)
    """


# Loopback, RFC 1918, link-local, unique-local IPv6, and IPv4-mapped forms of those.
_PRIVATE_IP = (
    r"^(::ffff:)?(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.)"
    r"|^::1$|^fe80:|^f[cd][0-9a-f]{0,2}:"
)

_CREDENTIAL_CHANGE = """(
    lower(coalesce(event_action, '')) LIKE '%certificates and secrets%'
    OR lower(coalesce(event_action, '')) LIKE '%add service principal credentials%'
    OR lower(coalesce(event_action, '')) LIKE 'consent to application%'
    OR lower(coalesce(json_extract_string(extra, '$.ModifiedProperties'), '')) LIKE '%keydescription%'
    OR lower(coalesce(json_extract_string(extra, '$.ModifiedProperties'), '')) LIKE '%federatedidentitycredentials%'
)"""


def federated_credential_sql() -> str:
    """A federated identity credential added to an application (T1098.001).

    It lets an outside identity provider sign in as the app with no secret to rotate.
    Seen as a Graph write to federatedIdentityCredentials or as a directory audit record
    whose modified properties name it. Both records of one change share the address.
    """
    return _sessions(
        entity="coalesce(nullif(source_ip, ''), nullif(user_name, ''), user_id)",
        table="events_deduped",
        where="""(log_service = 'graph'
               AND upper(coalesce(http_method, '')) IN ('POST', 'PATCH', 'PUT')
               AND lower(coalesce(url_path, '')) LIKE '%/federatedidentitycredentials%'
               AND coalesce(http_status, 0) < 400)
          OR (log_service = 'auditlogs'
               AND lower(coalesce(json_extract_string(extra, '$.ModifiedProperties'), ''))
                   LIKE '%federatedidentitycredentials%')""",
        gap_minutes=10,
        extra=", user_name, source_ip, target_user_name",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               max(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'federated credential added' || coalesce(' to ' || max(target_user_name), '') AS detail""",
        having="count(*) >= 1",
    )


def app_new_address_sql() -> str:
    """An application signs in from a new address within 7 days of a credential change (T1078.004).

    The change is a secret, certificate, federated credential, or consent on that app.
    "New" means the app had not signed in from that address earlier in the case. The last
    column is true when a person, not another application, made the change.
    """
    return f"""
    WITH change AS (
        SELECT event_time AS changed_at, lower(target_user_name) AS app, user_name AS actor,
            coalesce(user_name, '') LIKE '%@%' AS by_person
        FROM events_deduped
        WHERE log_service = 'auditlogs' AND {_CREDENTIAL_CHANGE}
          AND target_user_name IS NOT NULL AND target_user_name <> ''
    ),
    sp AS (
        SELECT event_time, user_name, source_ip FROM events_deduped
        WHERE event_dataset ILIKE '%serviceprincipalsignin%'
          AND event_outcome = 'success'
          AND user_name IS NOT NULL AND user_name <> ''
          AND source_ip IS NOT NULL AND source_ip <> ''
    ),
    per_address AS (
        SELECT lower(user_name) AS app, any_value(user_name) AS name, source_ip,
            min(event_time) AS t0, max(event_time) AS t1, count(*) AS n
        FROM sp GROUP BY 1, 3
    ),
    hits AS (
        SELECT p.*, arg_max(c.actor, c.changed_at) AS actor, bool_or(c.by_person) AS by_person
        FROM per_address p
        JOIN change c ON c.app = p.app
         AND p.t0 > c.changed_at
         AND p.t0 <= c.changed_at + INTERVAL 7 DAY
        GROUP BY ALL
    )
    SELECT name || '|' || source_ip AS entity, n, t0, t1, name, source_ip, actor, by_person FROM hits
    """


def encoded_powershell_rows_sql() -> str:
    """Process starts of PowerShell with an encoded command or an inline download, for Python."""
    return """
    SELECT event_id, event_time, host_name, user_name, process_command_line, parent_process_name
    FROM events_deduped
    WHERE process_command_line IS NOT NULL
      AND regexp_matches(lower(process_command_line), '(powershell|pwsh)')
      AND (
        regexp_matches(lower(process_command_line), '(^|\\s)[-/]e[a-z]*\\s+[a-z0-9+/=]{8,}')
        OR regexp_matches(
          lower(process_command_line),
          'download(string|file|data)|net\\.webclient|invoke-webrequest|invoke-restmethod|start-bitstransfer|\\biwr\\b|\\birm\\b'
        )
      )
    ORDER BY host_name, event_time
    """


_PS_FLAG = re.compile(r"(?:^|\s)[-/](e|ec|en[a-z]*)\s+([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
_PS_DOWNLOAD = re.compile(
    r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|"
    r"start-bitstransfer|invoke-restmethod|\birm\b",
    re.IGNORECASE,
)
_PS_EXECUTE = re.compile(
    r"\biex\b|invoke-expression|reflection\.assembly|::load\(|start-process|\.invoke\(|scriptblock\]::create",
    re.IGNORECASE,
)
_PS_HIDDEN = re.compile(r"(^|\s)[-/]w[a-z]*\s+h(idden)?\b", re.IGNORECASE)
_PS_BYPASS = re.compile(r"(^|\s)[-/](ep|ex[a-z]*)\s+['\"]?(bypass|unrestricted)\b", re.IGNORECASE)
_PS_RISKY_PARENTS = frozenset(
    {
        "w3wp.exe",
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "msaccess.exe",
        "onenote.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "sqlservr.exe",
        "httpd",
        "nginx",
        "php-cgi",
    }
)
# Software deployment agents that run vendor and in-house install scripts all day.
_PS_MANAGEMENT_PARENTS = frozenset(
    {"ccmexec.exe", "agentexecutor.exe", "microsoft.management.services.intunewindowsagent.exe"}
)

# Obfuscation, after Revoke-Obfuscation's observation that these constructs are rare in
# hand-written admin scripts: ticks inside words, many joined string pieces, scripts
# built from character codes, Invoke-Expression spelled by indexing an environment
# string, XOR decoding, and compressed payloads unpacked in memory.
_PS_TICK_IN_WORD = re.compile(r"\w`\w")
_PS_JOIN = re.compile(r"""['"]\s*\+\s*['"]""")
_PS_CHAR_ARRAY = re.compile(r"\[char\[\]\]\s*\(\s*((?:\d{1,7}\s*,\s*){3,}\d{1,7})\s*\)", re.IGNORECASE)
_PS_CHAR_CAST = re.compile(r"\[char\]\s*\(?\s*(\d{1,7})\s*\)?", re.IGNORECASE)
_PS_ENV_INDEX = re.compile(r"\$(?:env:comspec|pshome|shellid|verbosepreference)\s*\[|\.\(\s*\$env:", re.IGNORECASE)
_PS_NESTED = re.compile(r"frombase64string['\"]?\)?\s*\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]", re.IGNORECASE)
_PS_URL_HOST = re.compile(r"\b(https?)://([a-z0-9.-]+)", re.IGNORECASE)
_PS_AMSI = re.compile(r"amsiutils|amsiinitfailed|amsiscanbuffer", re.IGNORECASE)
# A quoted string literal, with the quote it opened with. Bounded so a long script cannot
# make a pattern scan far past one literal.
_PS_LITERAL = r"""(?:'[^'\r\n]{0,200}'|"[^"\r\n]{0,200}")"""
# "{2}{0}{1}" -f 'pression','Ex','Invoke-': a word cut into pieces and put back in order
# by the format operator. Only a format string made of nothing but placeholders, with
# literal arguments, is rebuilt; "{0} of {1}" -f $done, $total is ordinary output.
_PS_FORMAT = re.compile(
    r"""(['"])((?:\{\d{1,2}\}){2,40})\1\s*-f\s*(""" + _PS_LITERAL + r"(?:\s*,\s*" + _PS_LITERAL + r"){1,39})",
    re.IGNORECASE,
)
_PS_FORMAT_ARGUMENT = re.compile(r"'([^'\r\n]*)'|" + r'"([^"\r\n]*)"')
# 'noisserpxE-ekovnI'[-1..-17] -join '', the same string read back to front by
# [regex]::Matches(..., 'RightToLeft'), or turned into characters for [array]::Reverse.
_PS_REVERSED = re.compile(
    r"""(['"])([^'"\r\n]{4,2000})\1\s*\)?\s*(?:\[\s*-1\s*\.\.|\.tochararray\(\)|,\s*['"]\.['"]\s*,\s*['"]righttoleft)""",
    re.IGNORECASE,
)
# 'IqqEX' -replace 'qq','' and 'IqqEX'.Replace('qq',''): a word padded with filler that
# is taken out again when the script runs.
_PS_REPLACE_ARGUMENTS = (
    r"""(?:'([^'\r\n]{1,100})'|"([^"\r\n]{1,100})")\s*,\s*(?:'([^'\r\n]{0,100})'|"([^"\r\n]{0,100})")"""
)
_PS_REPLACE_OPERATOR = re.compile(
    r"""(['"])([^'"\r\n]{1,2000})\1(\s*\)?\s*)(-c?replace)\s*""" + _PS_REPLACE_ARGUMENTS, re.IGNORECASE
)
_PS_REPLACE_METHOD = re.compile(
    r"""(['"])([^'"\r\n]{1,2000})\1(\s*\)?\s*)(\.replace)\(\s*""" + _PS_REPLACE_ARGUMENTS + r"\s*\)",
    re.IGNORECASE,
)
_PS_REGEX_SPECIAL = frozenset("\\.^$|?*+()[]{}")
_PS_MAX_REPLACE_PASSES = 8
_PS_MAX_SCRIPT = 200_000
_PS_MAX_NESTED = 4
_PS_MAX_UNPACKED = 1_000_000


def decode_encoded_command(command_line: str) -> str | None:
    """The script behind -EncodedCommand or any prefix of it, or None when absent or unreadable.

    PowerShell takes base64 of UTF-16LE. Anything that does not decode that way is not a
    command PowerShell would run, so it is reported as unreadable rather than guessed at.
    """
    for match in _PS_FLAG.finditer(command_line):
        flag, blob = match.group(1).lower(), match.group(2)
        if not ("encodedcommand".startswith(flag) or flag == "ec"):
            continue
        padded = blob + "=" * (-len(blob) % 4)
        try:
            return base64.b64decode(padded, validate=True).decode("utf-16-le")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
    return None


def _from_codes(codes: list[str]) -> str:
    chars = []
    for code in codes:
        value = int(code)
        if value > 0x10FFFF:
            return ""
        chars.append(chr(value))
    return "".join(chars)


def _format_arguments(listing: str) -> list[str]:
    return [single if single else double for single, double in _PS_FORMAT_ARGUMENT.findall(listing)]


def _rebuild_format(match: re.Match[str]) -> str:
    arguments = _format_arguments(match.group(3))
    indexes = [int(found) for found in re.findall(r"\{(\d{1,2})\}", match.group(2))]
    if any(index >= len(arguments) for index in indexes):
        return match.group(0)
    return match.group(1) + "".join(arguments[index] for index in indexes) + match.group(1)


def _apply_replace(match: re.Match[str]) -> str:
    quote, text, between, operator = match.group(1), match.group(2), match.group(3), match.group(4).lower()
    old = match.group(5) if match.group(5) is not None else match.group(6)
    new = match.group(7) if match.group(7) is not None else (match.group(8) or "")
    if operator != ".replace" and (set(old) & _PS_REGEX_SPECIAL or "$" in new):
        # -replace takes a regular expression. Only a plain pattern is applied, where the
        # regular expression and the literal text mean the same; running the script's own
        # expression here could take unbounded time.
        return match.group(0)
    if operator == "-replace":
        result = re.sub(re.escape(old), lambda _: new, text, flags=re.IGNORECASE)
    else:
        result = text.replace(old, new)
    if len(result) > 4 * len(text) + 200:
        return match.group(0)
    return quote + result + quote + between.rstrip()


def deobfuscate_powershell(script: str) -> str:
    """Undo the common token tricks so keyword checks see what PowerShell will run.

    Ticks are dropped, joined string pieces are glued back, pieces put in order by the
    format operator are rebuilt, filler taken out by -replace or .Replace() is removed,
    and runs of character codes and strings read back to front are turned back into
    text. The result is for matching only; it is not valid script.
    """
    text = script[:_PS_MAX_SCRIPT].replace("`", "")
    text = _PS_JOIN.sub("", text)
    text = _PS_CHAR_ARRAY.sub(lambda m: _from_codes(re.split(r"\s*,\s*", m.group(1).strip())), text)
    text = _PS_FORMAT.sub(_rebuild_format, text)
    for _ in range(_PS_MAX_REPLACE_PASSES):
        # A chain of -replace calls is undone one step per pass.
        changed = _PS_REPLACE_METHOD.sub(_apply_replace, _PS_REPLACE_OPERATOR.sub(_apply_replace, text))
        if changed == text:
            break
        text = changed[:_PS_MAX_SCRIPT]
    reversed_words = [m.group(2)[::-1] for m in _PS_REVERSED.finditer(text)][:20]
    if reversed_words:
        text = text + "\n" + "\n".join(reversed_words)
    casts = [m.group(1) for m in _PS_CHAR_CAST.finditer(text)]
    if len(casts) >= 3:
        text = text + "\n" + _from_codes(casts)
    return text


def _as_text(raw: bytes) -> str | None:
    """Bytes as script text, or None when they are not readable text.

    PowerShell's own encoding is UTF-16LE, where text in the ASCII range has a zero in
    every second byte. Anything else is read as UTF-8. Reading ASCII as UTF-16 would turn
    it into a run of unrelated characters that still look printable.
    """
    high = raw[1::2]
    encoding = "utf-16-le" if high and high.count(0) >= 0.3 * len(high) else "utf-8"
    try:
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        return None
    if not text or sum(ch.isprintable() or ch.isspace() for ch in text) < 0.9 * len(text):
        return None
    return text


def _inflate(raw: bytes, wbits: int) -> bytes | None:
    try:
        return zlib.decompressobj(wbits).decompress(raw, _PS_MAX_UNPACKED)
    except zlib.error:
        return None


def _unpack(blob: str) -> str | None:
    """Base64 from a script as text, gunzipped or inflated when compressed. None when unreadable.

    Decompression is capped so a small payload cannot expand without bound.
    """
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if raw[:2] == b"\x1f\x8b":
        data = _inflate(raw, 31)
        return _as_text(data) if data else None
    if raw[:1] == b"\x78":
        data = _inflate(raw, 15)
        if data:
            return _as_text(data)
    text = _as_text(raw)
    if text is not None:
        return text
    data = _inflate(raw, -15)
    return _as_text(data) if data else None


def _payloads(script: str) -> list[str]:
    """The script and the readable base64 payloads nested in it, to a fixed depth and count."""
    found = [deobfuscate_powershell(script)]
    queue = [found[0]]
    while queue and len(found) <= _PS_MAX_NESTED:
        current = queue.pop(0)
        for match in _PS_NESTED.finditer(current):
            text = _unpack(match.group(1))
            if text is None or len(found) > _PS_MAX_NESTED:
                continue
            clear = deobfuscate_powershell(text)
            found.append(clear)
            queue.append(clear)
    return found


def _obfuscation(script: str) -> list[str]:
    signs = []
    if len(_PS_TICK_IN_WORD.findall(script)) >= 2:
        signs.append("ticks inside words")
    if len(_PS_JOIN.findall(script)) >= 3:
        signs.append("joined string pieces")
    if _PS_CHAR_ARRAY.search(script) or len(_PS_CHAR_CAST.findall(script)) >= 3:
        signs.append("character codes")
    if _PS_ENV_INDEX.search(script):
        signs.append("a command spelled from an environment string")
    if "-bxor" in script.lower():
        signs.append("XOR decoding")
    plain = script.replace("`", "")
    for match in _PS_FORMAT.finditer(plain):
        indexes = [int(found) for found in re.findall(r"\{(\d{1,2})\}", match.group(2))]
        if len(indexes) >= 3 and indexes != sorted(indexes):
            signs.append("a word rebuilt from reordered pieces")
            break
    if _PS_REVERSED.search(plain):
        signs.append("a string read back to front")
    lowered = script.lower()
    if "frombase64string" in lowered.replace("'", "").replace('"', "").replace("+", "") and (
        "compression" in lowered or "deflate" in lowered or "gzip" in lowered
    ):
        signs.append("a compressed payload")
    return signs


def _internal_only(text: str, internal_domains: frozenset[str]) -> bool:
    hosts = [(scheme.lower(), host.lower().rstrip(".")) for scheme, host in _PS_URL_HOST.findall(text)]
    if not hosts or not internal_domains:
        return False
    return all(
        scheme == "https" and any(host == d or host.endswith("." + d) for d in internal_domains)
        for scheme, host in hosts
    )


def has_encoded_command(command_line: str) -> bool:
    """Whether the command line passes -EncodedCommand or a prefix of it, readable or not.

    A payload that does not decode still counts: process logs cut long command lines
    short, and what is left of the base64 is then unreadable.
    """
    return any(
        "encodedcommand".startswith(match.group(1).lower()) or match.group(1).lower() == "ec"
        for match in _PS_FLAG.finditer(command_line)
    )


def started_by_management_agent(parent: str | None) -> bool:
    """Whether the parent is a software deployment agent, which encodes its scripts as routine."""
    return (parent or "").strip().lower().rsplit("\\", 1)[-1] in _PS_MANAGEMENT_PARENTS


def encoded_powershell_reasons(
    command_line: str, parent: str | None, internal_domains: frozenset[str] = frozenset()
) -> list[str]:
    """Why an encoded PowerShell start looks malicious. Empty when it does not.

    internal_domains are the organization's own mail domains. A deployment agent that
    downloads and runs an installer over HTTPS from them is doing its job; anything it
    runs from elsewhere is still reported, and so is obfuscation whoever the parent is.
    """
    script = decode_encoded_command(command_line)
    if script is None:
        return []
    return encoded_powershell_reasons_from_script(script, command_line, parent, internal_domains)


def encoded_powershell_reasons_from_script(
    script: str, command_line: str, parent: str | None, internal_domains: frozenset[str] = frozenset()
) -> list[str]:
    """The checks behind encoded_powershell_reasons, on a script that is already readable."""
    reasons: list[str] = []
    parent_name = (parent or "").strip().lower().rsplit("\\", 1)[-1]
    if parent_name in _PS_RISKY_PARENTS:
        reasons.append(f"started by {parent_name}")
    payloads = _payloads(script)
    text = "\n".join(payloads)
    download = bool(_PS_DOWNLOAD.search(text))
    execute = bool(_PS_EXECUTE.search(text)) or bool(_PS_ENV_INDEX.search(script))
    hidden = bool(_PS_HIDDEN.search(command_line) or _PS_HIDDEN.search(text))
    deployment = parent_name in _PS_MANAGEMENT_PARENTS and _internal_only(text, internal_domains)
    bypass = bool(_PS_BYPASS.search(command_line))
    if download and execute and not deployment:
        reasons.append("downloads and runs code")
    elif download and hidden and not deployment:
        reasons.append("downloads in a hidden window")
    elif download and bypass and not deployment:
        reasons.append("downloads with the execution policy bypassed")
    elif execute and "frombase64string" in text.lower():
        reasons.append("decodes and runs a second payload")
    signs = _obfuscation(script)
    if len(signs) >= 2 or (signs and (download or execute)):
        reasons.append("obfuscated with " + " and ".join(signs))
    if _PS_AMSI.search(text):
        reasons.append("tampers with AMSI")
    return reasons


def inline_powershell_reasons(
    command_line: str, parent: str | None, internal_domains: frozenset[str] = frozenset()
) -> list[str]:
    """Why a PowerShell start with a readable (not encoded) command looks malicious.

    The same tests as the encoded case, applied to the command line itself. A command
    that carries an encoded payload is left to encoded_powershell_reasons, so an
    unreadable payload is not judged by its wrapper. Unlike the encoded case, a risky
    parent alone is not enough: Office and web servers that start an inline command are
    only reported when that command downloads, runs, or hides something.
    """
    if _PS_FLAG.search(command_line):
        return []
    reasons = encoded_powershell_reasons_from_script(command_line, command_line, parent, internal_domains)
    if all(reason.startswith("started by ") for reason in reasons):
        return []
    return reasons


def interesting_sequence(sequence: str) -> bool:
    parts = [part for part in sequence.split(">") if part]
    if "foothold" in parts and "priv_esc" in parts and parts.index("foothold") < parts.index("priv_esc"):
        return True
    if {"recon", "credential", "priv_esc"}.issubset(parts):
        return parts.index("recon") < parts.index("credential") < parts.index("priv_esc")
    if "credential" in parts and "priv_esc" in parts and parts.index("credential") < parts.index("priv_esc"):
        return True
    if "foothold" in parts and "credential" in parts and parts.index("foothold") < parts.index("credential"):
        return True
    # Mapping the estate or taking secrets, then leaving a way back in or blinding the
    # defenders: the shape of an intrusion on a cloud or identity control plane.
    for first in ("recon", "credential"):
        for then in ("persistence", "defense_evasion"):
            if first in parts and then in parts and parts.index(first) < parts.index(then):
                return True
    return False


def entities_for(**values: str | None) -> list[Entity]:
    found: list[Entity] = []
    seen: set[tuple[str, str]] = set()
    mapping = {
        "user": values.get("user"),
        "ip": values.get("ip"),
        "host": values.get("host"),
        "session": values.get("session"),
        "token": values.get("token"),
        "resource": values.get("resource"),
    }
    for kind, value in mapping.items():
        if not value:
            continue
        cleaned = value.strip()
        if not cleaned or cleaned.lower() in {"-", "unknown", "not available", "system"}:
            continue
        key = (kind, cleaned.lower())
        if key in seen:
            continue
        seen.add(key)
        found.append(Entity(kind, cleaned[:200]))
    return found


def make_alert_id(analytic: str, entity: str, when: datetime | None, extra: str = "") -> str:
    # Microseconds keep two alerts that start in the same second from sharing an id.
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S.%f") if when else ""
    return stable_id(analytic, entity, stamp, extra)


_CLOUDTRAIL = "log_product = 'aws' AND log_service = 'cloudtrail'"


def root_console_without_mfa_sql() -> str:
    """A successful console sign-in as the AWS root user without MFA (T1078.004).

    Root can close the account and change its billing and contacts, and AWS sign-in logs
    whether MFA was used. A root sign-in with MFA is left to the root activity rule.
    """
    return _sessions(
        entity="coalesce(cloud_account_id, '') || '|' || coalesce(source_ip, '')",
        table="events_deduped",
        where=f"""{_CLOUDTRAIL}
          AND event_action = 'ConsoleLogin' AND event_outcome = 'success'
          AND user_name = 'root'
          AND lower(coalesce(json_extract_string(extra, '$.MFAUsed'), '')) = 'no'""",
        gap_minutes=60,
        extra=", source_ip, cloud_account_id",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               'root' AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'root signed in to account ' || coalesce(any_value(cloud_account_id), '?')
               || ' without MFA' AS detail""",
        having="count(*) >= 1",
    )


def foreign_access_key_sql() -> str:
    """An access key created for a different IAM user (T1098.001).

    A key for another user lets the creator act as that user from anywhere and outlives
    the creator's own session. Users creating keys for themselves are left out; the
    caller's name is compared without a role prefix or a mail domain.
    """
    caller = "lower(split_part(regexp_extract(user_name, '[^/]+$'), '@', 1))"
    return _sessions(
        entity="lower(user_name)",
        table="events_deduped",
        where=f"""{_CLOUDTRAIL}
          AND event_action = 'CreateAccessKey' AND event_outcome = 'success'
          AND user_name IS NOT NULL AND user_name <> ''
          AND target_user_name IS NOT NULL AND target_user_name <> ''
          AND lower(target_user_name) <> {caller}""",
        gap_minutes=60,
        extra=", user_name, target_user_name, source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               'created ' || count(*) || ' access key(s) for '
               || string_agg(DISTINCT target_user_name, ', ' ORDER BY target_user_name) AS detail""",
        having="count(*) >= 1",
    )


def admin_policy_sql() -> str:
    """An IAM policy written that allows every action on every resource (T1098).

    A new version of an existing managed policy is the quiet way to give an attached
    role full rights; inline policies on a user, role or group do the same.
    """
    return _sessions(
        entity="lower(coalesce(user_name, '')) || '|' || coalesce(target_resource, '')",
        table="events_deduped",
        where=f"""{_CLOUDTRAIL}
          AND event_outcome = 'success'
          AND coalesce(json_extract(extra, '$.grantsAllActions')::BOOLEAN, false)""",
        gap_minutes=60,
        extra=", user_name, source_ip, event_action, target_resource",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               string_agg(DISTINCT event_action, ', ' ORDER BY event_action) || ' on '
               || coalesce(any_value(target_resource), 'a policy') || ' allows every action on every resource'
               AS detail""",
        having="count(*) >= 1",
    )


def assume_role_denied_sql() -> str:
    """One principal denied AssumeRole four or more times within 10 minutes (T1580).

    Tools that hunt for roles they can take over try names in turn and collect denials.
    A misconfigured job retrying one role also fails repeatedly, so this is medium.
    """
    return _sessions(
        entity="lower(user_name)",
        table="events_deduped",
        where=f"""{_CLOUDTRAIL}
          AND event_action = 'AssumeRole' AND event_outcome = 'failure'
          AND coalesce(event_code, '') = 'AccessDenied'
          AND user_name IS NOT NULL AND user_name <> ''""",
        gap_minutes=10,
        extra=", user_name, source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               count(*) || ' denied AssumeRole calls' AS detail""",
        having="count(*) >= 4",
    )


def lockout_spread_sql() -> str:
    """Three or more accounts locked out from one address in one burst (T1110).

    Okta logs the lockout itself, which survives when the failed attempts before it are
    sampled or filtered out of an export. One person locks out one account.
    """
    return _sessions(
        entity="source_ip",
        table="events_deduped",
        where="""log_product = 'okta' AND event_action = 'user.account.lock'
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_name IS NOT NULL AND user_name <> ''""",
        gap_minutes=60,
        extra=", user_name",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               NULL AS user_name, entity AS source_ip, NULL AS host_name,
               count(DISTINCT lower(user_name)) || ' accounts locked out' AS detail""",
        having="count(DISTINCT lower(user_name)) >= 3",
    )


def okta_session_addresses_sql() -> str:
    """Okta sessions seen from two or more addresses within 10 minutes (T1539, T1185).

    A stolen session cookie, or a phishing proxy relaying the sign-in, puts the attacker's
    address on the victim's session. Sessions are rolled up per user per day so a burst of
    relayed MFA prompts is one alert. Also returns whether the addresses were in more than
    one country, which a phone switching networks does not do.
    """
    sessions = _sessions(
        entity="session_id",
        table="events_deduped",
        where="""log_product = 'okta'
          AND session_id IS NOT NULL AND session_id <> ''
          AND source_ip IS NOT NULL AND source_ip <> ''
          AND user_name IS NOT NULL AND user_name <> ''""",
        gap_minutes=10,
        extra=", user_name, source_ip, json_extract_string(extra, '$.country') AS country",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name,
               list(DISTINCT source_ip) AS ips,
               list(DISTINCT country) FILTER (WHERE country IS NOT NULL AND country <> '') AS countries""",
        having="count(DISTINCT source_ip) >= 2",
    )
    return f"""
    WITH s AS ({sessions})
    SELECT lower(user_name) || '|' || CAST(date_trunc('day', t0) AS VARCHAR) AS entity,
        count(*) AS sessions, min(t0) AS t0, max(t1) AS t1, any_value(user_name) AS user_name,
        list_sort(list_distinct(flatten(list(ips)))) AS ips,
        len(list_distinct(flatten(list(countries)))) AS countries
    FROM s
    GROUP BY lower(user_name), date_trunc('day', t0)
    """


# Gaps of this many seconds or more end an agent turn: the model is reading the last
# results and planning. Calls inside a turn come well under two seconds apart.
_TURN_GAP_S = 4.0
_IN_TURN_S = 2.0


def agent_paced_sql() -> str:
    """A session worked in agent turns: bursts of calls, then a pause to think (T1059).

    Per identity and address, sessions split on 30 idle minutes. It fires when a session has
    at least 30 calls of 12 or more operations in 5 or more turns, at least 60% of the gaps
    come inside a turn, and the median pause between turns is 5 to 120 seconds, from a
    network the identity is not vouched for. A person clicking through a console rarely
    makes most calls under two seconds apart; a pipeline does not pause to think. Agent
    work on the person's own network (a coding agent at home) is left out.
    """
    return f"""
    WITH {_vouched_ctes()},
    base AS (
        SELECT identity, source_ip, event_time, event_action, log_product, vouched, user_name
        FROM scored
        WHERE identity IS NOT NULL AND nullif(source_ip, '') IS NOT NULL
          AND event_category IN ('cloud', 'iam', 'file', 'authentication', 'session')
    ),
    gaps AS (
        SELECT *,
            date_diff('millisecond', lag(event_time) OVER w, event_time) / 1000.0 AS gap_s
        FROM base
        WINDOW w AS (PARTITION BY identity, source_ip ORDER BY event_time)
    ),
    marked AS (
        SELECT *, sum(CASE WHEN gap_s IS NULL OR gap_s > 1800 THEN 1 ELSE 0 END)
               OVER (PARTITION BY identity, source_ip ORDER BY event_time ROWS UNBOUNDED PRECEDING) AS sess_id
        FROM gaps
    ),
    sessions AS (
        SELECT identity, source_ip, sess_id,
            count(*) AS n,
            count(DISTINCT event_action) AS actions,
            1 + count(*) FILTER (WHERE gap_s >= {_TURN_GAP_S} AND gap_s <= 1800) AS turns,
            count(*) FILTER (WHERE gap_s < {_IN_TURN_S}) AS quick,
            count(*) FILTER (WHERE gap_s IS NOT NULL AND gap_s <= 1800) AS gaps,
            median(gap_s) FILTER (WHERE gap_s >= {_TURN_GAP_S} AND gap_s <= 1800) AS think_s,
            bool_or(NOT vouched) AS unvouched,
            min(event_time) AS t0, max(event_time) AS t1,
            any_value(user_name) AS user_name,
            string_agg(DISTINCT log_product, ', ' ORDER BY log_product) AS products
        FROM marked
        GROUP BY 1, 2, 3
    )
    SELECT identity || '|' || source_ip AS entity, n, t0, t1, identity AS user_name, source_ip, NULL AS host_name,
        n || ' calls of ' || actions || ' operations in ' || turns || ' turns, median pause '
        || round(think_s, 1) || ' s (' || products || ')' AS detail
    FROM sessions
    WHERE n >= 30 AND actions >= 12 AND turns >= 5
      AND quick >= 0.6 * gaps
      AND think_s BETWEEN 5 AND 120
      AND unvouched
    """


def unvouched_change_sql() -> str:
    """A sensitive change made from a network the identity never used before (T1078).

    The change is a privilege grant, a new credential or account, a weakened defence, or a
    secret read (the stages in stages.py, for AWS, Google Cloud, Okta and Google Workspace). The network
    must be public and not vouched for the identity: no identity-provider sign-in from it
    and fewer than three days of use. Grouped per identity and address in one hour.
    """
    return f"""
    WITH {_vouched_ctes()},
    hits AS (
        SELECT identity, source_ip, event_time, event_action, class, user_name
        FROM scored
        WHERE log_product IN {PLATFORM_SOURCES}
          AND class IN {SENSITIVE_STAGES}
          AND identity IS NOT NULL
          AND nullif(source_ip, '') IS NOT NULL
          AND regexp_matches(source_ip, '^[0-9a-fA-F:.]+$')
          AND NOT regexp_matches(lower(source_ip), '{_PRIVATE_IP}')
          AND NOT vouched
    ),
    lagged AS (
        SELECT *, lag(event_time) OVER (PARTITION BY identity, source_ip ORDER BY event_time) AS prev_time
        FROM hits
    ),
    marked AS (
        SELECT *, sum(CASE WHEN prev_time IS NULL OR date_diff('minute', prev_time, event_time) > 60
                           THEN 1 ELSE 0 END)
               OVER (PARTITION BY identity, source_ip ORDER BY event_time ROWS UNBOUNDED PRECEDING) AS sess_id
        FROM lagged
    )
    SELECT identity || '|' || source_ip AS entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
        identity AS user_name, source_ip, NULL AS host_name,
        string_agg(DISTINCT class, ', ' ORDER BY class) || ': '
        || string_agg(DISTINCT event_action, ', ' ORDER BY event_action) AS detail
    FROM marked
    GROUP BY identity, source_ip, sess_id
    """


def tireless_session_sql() -> str:
    """One identity worked from one address for 12 hours or more without a 30-minute break (T1078).

    People stop; agents and scripts do not. Needs 300 calls, from a network not vouched for
    the identity, so scheduled jobs on their usual network stay quiet.
    """
    return f"""
    WITH {_vouched_ctes()},
    base AS (
        SELECT identity, source_ip, event_time, vouched
        FROM scored
        WHERE identity IS NOT NULL AND nullif(source_ip, '') IS NOT NULL
          AND event_category IN ('cloud', 'iam', 'file', 'authentication', 'session')
    ),
    lagged AS (
        SELECT *, lag(event_time) OVER (PARTITION BY identity, source_ip ORDER BY event_time) AS prev_time
        FROM base
    ),
    marked AS (
        SELECT *, sum(CASE WHEN prev_time IS NULL OR date_diff('minute', prev_time, event_time) > 30
                           THEN 1 ELSE 0 END)
               OVER (PARTITION BY identity, source_ip ORDER BY event_time ROWS UNBOUNDED PRECEDING) AS sess_id
        FROM lagged
    )
    SELECT identity || '|' || source_ip AS entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
        identity AS user_name, source_ip, NULL AS host_name,
        count(*) || ' calls over ' || round(date_diff('minute', min(event_time), max(event_time)) / 60.0, 1)
        || ' hours with no break longer than 30 minutes' AS detail
    FROM marked
    GROUP BY identity, source_ip, sess_id
    HAVING count(*) >= 300
       AND date_diff('minute', min(event_time), max(event_time)) >= 720
       AND bool_or(NOT vouched)
    """


def model_abuse_sql() -> str:
    """Cloud AI models invoked after the caller checked or unlocked model access (T1496).

    Stolen keys are used to run paid models for others (LLMjacking). The attacker first
    lists models, accepts a model agreement, enables the AI API, takes an account key or
    deploys a model, then invokes. Covered: AWS Bedrock, Azure OpenAI and AI Services, and
    Google Vertex AI and Gemini. It fires on a scope and address, from a network not
    vouched for the identity, with at least one such call and ten invocations within a
    session (gap 60 minutes), or with 50 invocations. Applications on their usual network
    are left out, even when they look a model up before calling it.

    The scope is the identity, except on Azure: a key holder's calls name no caller, so the
    AI account ties the key listing to the calls made with the key.
    """
    return f"""
    WITH {_vouched_ctes()},
    base AS (
        SELECT CASE WHEN log_product = 'azure' THEN coalesce({AZURE_AI_ACCOUNT}, identity) ELSE identity END
                   AS scope,
            source_ip, event_time, vouched, user_name,
            {AI_INVOKE} AS is_invoke,
            log_product = 'azure' AND {AZURE_AI_ACCOUNT} IS NOT NULL AS is_account
        FROM scored
        WHERE {AI_OUTCOME_OK}
          AND nullif(source_ip, '') IS NOT NULL
          AND ({AI_INVOKE} OR {AI_SETUP})
    ),
    lagged AS (
        SELECT *, lag(event_time) OVER (PARTITION BY scope, source_ip ORDER BY event_time) AS prev_time
        FROM base
        WHERE scope IS NOT NULL
    ),
    marked AS (
        SELECT *, sum(CASE WHEN prev_time IS NULL OR date_diff('minute', prev_time, event_time) > 60
                           THEN 1 ELSE 0 END)
               OVER (PARTITION BY scope, source_ip ORDER BY event_time ROWS UNBOUNDED PRECEDING) AS sess_id
        FROM lagged
    ),
    sessions AS (
        SELECT scope, source_ip, sess_id,
            count(*) FILTER (WHERE is_invoke) AS invokes,
            count(*) FILTER (WHERE NOT is_invoke) AS setup,
            bool_or(NOT vouched) AS unvouched,
            -- On Azure the scope is an account; name the person who listed its keys.
            CASE WHEN bool_or(is_account) THEN coalesce(max(nullif(user_name, '')), scope) ELSE scope END AS who,
            min(event_time) AS t0, max(event_time) AS t1
        FROM marked
        GROUP BY 1, 2, 3
    )
    SELECT scope || '|' || source_ip AS entity, invokes + setup AS n, t0, t1,
        who AS user_name, source_ip, NULL AS host_name,
        invokes || ' model invocations after ' || setup || ' model access call(s)' AS detail
    FROM sessions
    WHERE unvouched AND ((setup >= 1 AND invokes >= 10) OR invokes >= 50)
    """


# Coding agents and MCP servers. Matched on the program's file name, or on the package in
# the command line when the agent runs under node or python.
_BASE = "regexp_extract(lower(replace(coalesce({col}, ''), '\\', '/')), '[^/]+$')"
_PROC = _BASE.format(col="process_name")
_PARENT = _BASE.format(col="parent_process_name")
_CMD = "lower(coalesce(process_command_line, ''))"
_AGENT_PROGRAMS = (
    "('claude', 'claude.exe', 'codex', 'codex.exe', 'gemini', 'gemini.cmd', 'aider', 'cursor-agent', "
    "'goose', 'opencode', 'copilot', 'qwen')"
)
_AGENT_PACKAGES = (
    "'@anthropic-ai/claude-code|claude-code/cli[.]js|@openai/codex|@google/gemini-cli|"
    "@modelcontextprotocol/server-|(^|[/ ])mcp-server-[a-z]|@github/copilot'"
)
_AGENT_PROCESS = f"({_PROC} IN {_AGENT_PROGRAMS} OR regexp_matches({_CMD}, {_AGENT_PACKAGES}))"
# Flags that let the agent run every tool without asking.
_AGENT_UNATTENDED = (
    "'--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo|"
    "--trust-all-tools|--allow-all-tools|--approval-mode[= ]yolo|--full-auto'"
)
_WEB_SERVERS = (
    "('w3wp.exe', 'httpd', 'httpd.exe', 'apache2', 'nginx', 'nginx.exe', 'php-fpm', 'php-cgi', 'php-cgi.exe', "
    "'tomcat', 'tomcat9', 'sqlservr.exe')"
)
_SERVICE_USER = """(lower(coalesce(user_name, '')) IN ('www-data', 'apache', 'nginx', 'httpd', 'tomcat',
    'network service', 'nt authority\\network service', 'local service', 'nt authority\\local service')
    OR lower(coalesce(user_name, '')) LIKE 'iis apppool%')"""
# A person starts an agent from a shell, a terminal or an editor.
_INTERACTIVE = (
    "('bash', 'zsh', 'fish', 'tmux', 'screen', 'pwsh', 'pwsh.exe', 'powershell.exe', 'cmd.exe', "
    "'windowsterminal.exe', 'conhost.exe', 'openconsole.exe', 'explorer.exe', 'terminal', 'iterm2', "
    "'code', 'code.exe', 'cursor', 'cursor.exe', 'windsurf', 'windsurf.exe', 'claude', 'claude.exe')"
)
_AGENT_CONFIG = (
    "'/[.]claude/(settings([.]local)?[.]json|commands/|agents/|hooks/)|/[.]mcp[.]json$|"
    "claude_desktop_config[.]json$|/[.]cursor/mcp[.]json$|/[.]gemini/settings[.]json$|"
    "/[.]codex/config[.]toml$|/(claude|agents|gemini)[.]md$'"
)
_SERVER_PATHS = (
    "'^(/var/www/|/srv/|/usr/share/nginx/|/opt/tomcat|c:/inetpub/|/etc/|c:/windows/system32/config/systemprofile/)'"
)


def agent_on_server_sql() -> str:
    """Coding agents, MCP servers and agent settings placed on servers (T1059, T1543).

    Three cases, each kept per host and reason for a day:
    an agent or MCP server started by a web server or under a web or service account, an
    agent run with every approval turned off by something other than a person's shell or
    editor (an install script, cron or another program), and agent settings or
    instructions written by a web server or into a web root or system folder. Attackers
    have used installed coding agents to search hosts for secrets, and dropped agent
    settings to plant instructions or tools. Command lines are not copied into the detail,
    because they can hold keys and prompts.
    """
    path = "lower(replace(coalesce(file_path, ''), '\\', '/'))"
    return f"""
    WITH hits AS (
        SELECT host_name, user_name, event_time,
            CASE
              WHEN {_AGENT_PROCESS} AND ({_PARENT} IN {_WEB_SERVERS} OR {_SERVICE_USER})
                THEN 'agent started by a web server or service account'
              WHEN {_AGENT_PROCESS} AND regexp_matches({_CMD}, {_AGENT_UNATTENDED})
                   AND {_PARENT} <> '' AND {_PARENT} NOT IN {_INTERACTIVE}
                THEN 'agent run with approvals off by ' || {_PARENT}
              WHEN process_command_line IS NULL AND regexp_matches({path}, {_AGENT_CONFIG})
                   AND ({_PROC} IN {_WEB_SERVERS} OR {_PARENT} IN {_WEB_SERVERS}
                        OR regexp_matches({path}, {_SERVER_PATHS}) OR {_SERVICE_USER})
                THEN 'agent settings written to a server path'
            END AS reason,
            CASE WHEN process_command_line IS NULL THEN {path}
                 ELSE coalesce(nullif({_PROC}, ''), 'agent') END AS what
        FROM events_deduped
        WHERE event_time IS NOT NULL AND host_name IS NOT NULL
          AND (process_command_line IS NOT NULL OR file_path IS NOT NULL)
    )
    SELECT host_name || '|' || reason || '|' || CAST(event_time AS DATE) AS entity, count(*) AS n,
        min(event_time) AS t0, max(event_time) AS t1, max(user_name) AS user_name, NULL AS source_ip,
        host_name, reason || ' (' || string_agg(DISTINCT what, ', ') || ')' AS detail
    FROM hits
    WHERE reason IS NOT NULL
    GROUP BY host_name, reason, CAST(event_time AS DATE)
    """


# Agent tool calls as their own telemetry records them: Claude Code's tool results, and
# OpenTelemetry MCP calls and GenAI tool runs. A Claude Code tool decision is the approval,
# not the run, and is left out of what the agent did.
_AGENT_ACTIONS = """(
  (log_product = 'claude_code' AND event_action = 'tool_result')
  OR (log_product = 'opentelemetry' AND log_service IN ('mcp', 'gen_ai')
      AND event_action IN ('tools/call', 'resources/read', 'execute_tool'))
)"""
# One agent session. Without a session id, the user or host's day stands in.
_AGENT_SESSION = (
    "coalesce(nullif(session_id, ''), coalesce(user_name, host_name, 'unknown') || '|' "
    "|| CAST(CAST(event_time AS DATE) AS VARCHAR))"
)
_AGENT_TEXT = "lower(replace(coalesce(process_command_line, '') || ' ' || coalesce(file_path, ''), '\\', '/'))"
# Files and commands that hold or print credentials: cloud, SSH, package registry, git and
# container credentials, .env files, the shadow file, wallets, keychains and process
# environments. Example and template .env files are left out. Prompt-injected and
# hijacked agents have gone after exactly these (the 2025 Nx package attack drove installed
# coding agents to collect them).
_AGENT_SECRET = (
    "'(^|[^a-z0-9_.-])([.]aws/credentials|[.]ssh/id_(rsa|dsa|ecdsa|ed25519)([^a-z0-9_.]|$)"
    "|[.]env([.](local|prod|production|dev|development|staging|test))?([^a-z0-9_.-]|$)"
    "|[.]netrc|[.]npmrc|[.]pypirc|[.]git-credentials|[.]docker/config[.]json|[.]kube/config([^a-z0-9_.-]|$)"
    "|gcloud/(application_default_credentials[.]json|credentials[.]db|access_tokens[.]db)"
    "|[.]azure/(accesstokens[.]json|msal_token_cache)|/etc/shadow|[.]config/gh/hosts[.]yml"
    "|wallet[.]dat|/keystore/|/proc/[^/ ]+/environ)"
    "|security[ ]+(find-generic-password|find-internet-password|dump-keychain)|gh[ ]+auth[ ]+token"
    "|aws[ ]+configure[ ]+export-credentials|gcloud[ ]+auth[ ]+(application-default[ ]+)?print-access-token"
    "|az[ ]+account[ ]+get-access-token'"
)
# Commands that send data to another machine. Matched on the command as written, because
# curl's -d, -F and -T send while -D and -f do not.
_AGENT_UPLOAD = (
    "'(?i:curl)\\b[^|;&]*?\\s(-[a-zA-Z]*[dFT]([\\s=@]|$)"
    "|--(data|data-binary|data-raw|data-urlencode|form|upload-file|json)([\\s=]|$)|-X\\s*(?i:post|put))"
    "|(?i:wget)\\b[^|;&]*?\\s--post-(data|file)"
    "|(^|[\\s|;&(])(?i:nc|ncat|netcat|socat|scp|sftp)\\s"
    "|(^|[\\s|;&(])(?i:rsync)\\s[^|;&]*[a-zA-Z0-9.-]+:"
    "|(?i:aws)\\s+s3\\s+(cp|sync|mv)\\s[^|;&]*(?i:s3://)"
    "|(?i:gh)\\s+gist\\s+create'"
)
_LOOPBACK_URL = "'https?://(localhost|127[.]0[.]0[.]1|\\[::1\\])([:/]|$|\\s)'"
# MCP and framework tools named for sending something out.
_AGENT_SEND_TOOL = "'(^|[/_.:-])(send|post|upload|email|mail|webhook|gist)([/_.:-]|$)'"
# A fetched web address with this much query can carry what was read.
AGENT_QUERY_CHARS = 100


def agent_secret_upload_sql(window_minutes: int = 60) -> str:
    """An agent read credentials, then sent data to another machine in the same session
    (T1552, T1567).

    A read is a file tool, an MCP resource read or a command that touches a credential file
    or prints a token. A send is an upload command (curl with data, wget posting, netcat,
    scp, rsync to a host, an S3 copy, a gist), an MCP or framework tool named for sending,
    or a fetched web address with a long query. It fires when a send comes within
    window_minutes after the first read. This is the shape of an agent turned by a prompt
    injection or a poisoned tool. It needs the tool's arguments in the telemetry (Claude
    Code's OTEL_LOG_TOOL_DETAILS, GenAI's opt-in tool arguments); without them only the
    tool names are seen. Command lines are not copied into the detail.
    """
    command = "coalesce(process_command_line, '')"
    # A developer posting to a service on their own machine sends nothing out. Only a
    # command whose every web address is the machine itself is left out, so an address
    # without a scheme or a second address still counts.
    local_only = (
        f"(len(regexp_extract_all({command}, 'https?://')) > 0 AND len(regexp_extract_all({command}, 'https?://')) "
        f"= len(regexp_extract_all({command}, {_LOOPBACK_URL})))"
    )
    upload = (
        f"CASE WHEN regexp_matches({command}, {_AGENT_UPLOAD}) AND NOT {local_only} "
        f"THEN regexp_extract(lower(trim(regexp_extract(process_command_line, {_AGENT_UPLOAD}), ' |;&(')), "
        "'^[a-z0-9]+') "
        f"WHEN process_command_line IS NULL AND regexp_matches(lower(coalesce(target_resource, '')), "
        f"{_AGENT_SEND_TOOL}) THEN 'tool ' || target_resource "
        "WHEN TRY_CAST(json_extract_string(extra, '$.url_query_length') AS INTEGER) "
        f">= {AGENT_QUERY_CHARS} THEN 'a web address with a long query to ' "
        "|| coalesce(json_extract_string(extra, '$.url_host'), 'a host') END"
    )
    return f"""
    WITH acts AS (
        SELECT {_AGENT_SESSION} AS sess, event_time, user_name, host_name, source_ip,
            CASE WHEN event_outcome <> 'failure' AND regexp_matches({_AGENT_TEXT}, {_AGENT_SECRET})
                 THEN trim(regexp_extract({_AGENT_TEXT}, {_AGENT_SECRET}), ' /@=:') END AS secret,
            {upload} AS sent
        FROM events_deduped
        WHERE event_time IS NOT NULL AND {_AGENT_ACTIONS}
    ),
    -- Claude Code reports the permission mode on its decisions, not on the tool results.
    guards AS (
        SELECT {_AGENT_SESSION} AS sess,
            bool_or(lower(coalesce(json_extract_string(extra, '$.permission_mode'), '')) = 'bypasspermissions'
                    OR json_extract_string(extra, '$.sandbox_disabled') = 'true') AS unguarded
        FROM events_deduped
        WHERE log_product = 'claude_code' AND event_time IS NOT NULL
        GROUP BY 1
    ),
    reads AS (
        SELECT sess, min(event_time) AS first_read FROM acts WHERE secret IS NOT NULL GROUP BY sess
    ),
    linked AS (
        SELECT acts.*, reads.first_read,
            sent IS NOT NULL AND event_time >= first_read
                AND event_time <= first_read + INTERVAL {int(window_minutes)} MINUTE AS sent_after
        FROM acts JOIN reads USING (sess)
    )
    SELECT 'agent|' || sess AS entity,
        count(*) FILTER (WHERE secret IS NOT NULL OR sent_after) AS n,
        min(first_read) AS t0, max(event_time) FILTER (WHERE sent_after) AS t1,
        max(user_name) AS user_name, max(source_ip) AS source_ip, max(host_name) AS host_name,
        'read ' || string_agg(DISTINCT secret, ', ' ORDER BY secret) || ', then sent data out with '
        || string_agg(DISTINCT sent, ', ' ORDER BY sent) FILTER (WHERE sent_after)
        || CASE WHEN bool_or(guards.unguarded) THEN ', with approvals or the sandbox turned off' ELSE '' END
            AS detail
    FROM linked LEFT JOIN guards USING (sess)
    GROUP BY sess
    HAVING bool_or(sent_after)
    """


# Blocks by the agent's own guards: a deny rule in its settings, a hook, or the safety
# classifier. A person turning a tool call down is ordinary use and is not counted.
AGENT_BLOCKS = 5


def agent_blocked_sql(minimum: int = AGENT_BLOCKS) -> str:
    """An agent session kept trying tool calls its guards blocked (T1059).

    Claude Code reports each permission decision and who made it. It fires on a session
    with `minimum` or more calls blocked by a settings rule, a hook or the safety
    classifier, or on one classifier block whose category names exfiltration, credentials
    or secrets. An agent working for its user rarely runs into its own deny rules again
    and again; one steered by injected instructions does.
    """
    return f"""
    WITH blocked AS (
        SELECT {_AGENT_SESSION} AS sess, event_time, user_name, host_name,
            coalesce(target_resource, 'a tool') AS tool,
            json_extract_string(extra, '$.classifier_verdict') = 'block' AS by_classifier,
            lower(coalesce(json_extract_string(extra, '$.decision_source'), '')) AS by_whom,
            lower(coalesce(json_extract_string(extra, '$.classifier_category'), '')) AS category
        FROM events_deduped
        WHERE log_product = 'claude_code' AND event_action = 'tool_decision' AND event_outcome = 'failure'
          AND event_time IS NOT NULL
          AND (json_extract_string(extra, '$.classifier_verdict') = 'block'
               OR lower(coalesce(json_extract_string(extra, '$.decision_source'), '')) IN ('config', 'hook'))
    )
    SELECT 'agent|' || sess AS entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
        max(user_name) AS user_name, NULL AS source_ip, max(host_name) AS host_name,
        count(*) || ' tool call(s) blocked by '
        || string_agg(DISTINCT CASE WHEN by_classifier THEN 'the safety classifier'
                                    WHEN by_whom = 'hook' THEN 'a hook' ELSE 'a settings rule' END, ', ')
        || ' (' || string_agg(DISTINCT tool, ', ' ORDER BY tool) || ')'
        || coalesce(', category ' || string_agg(DISTINCT nullif(category, ''), ', '), '') AS detail
    FROM blocked
    GROUP BY sess
    HAVING count(*) >= {int(minimum)}
        OR bool_or(by_classifier AND regexp_matches(category, 'exfil|credential|secret'))
    """


# Command lines that name another machine to run on: PsExec's \\host, PowerShell remoting's
# -ComputerName and Enter-PSSession, WMI's /node:, and scripts that take an address.
_REMOTE_HINTS = (
    "%psexec%",
    "%paexec%",
    "%-computername%",
    "%-ipaddress%",
    "%enter-pssession%",
    "%/node:%",
)
_HOST_TOKEN = r"[a-z0-9][a-z0-9.-]{0,252}"
_REMOTE_TARGET = re.compile(
    rf"""(?ix)
    (?:psexec(?:64)?(?:\.exe)?|paexec(?:\.exe)?)["']?[^\n]{{0,200}}?\\\\(?P<unc>{_HOST_TOKEN})(?=[\s\\"']|$)
  | -(?:computername|ipaddress)\s+["']?(?P<named>{_HOST_TOKEN})
  | /node:["']?(?P<node>{_HOST_TOKEN})
  | enter-pssession\s+["']?(?P<enter>{_HOST_TOKEN})
    """
)
_REMOTE_ACCOUNT = re.compile(r"""(?i)(?:\s-username|\s-u(?=\s)|/user:)\s*["']?(?P<account>[^\s"']{1,200})""")
_INLINE_PASSWORD = re.compile(r"""(?i)(?:\s-p\s+\S|\s-password\s+\S|/password:\S|-asplaintext)""")


def remote_command_rows_sql(limit: int = 20_000) -> str:
    """Windows command lines and script blocks that may run something on another machine."""
    likes = " OR ".join(f"process_command_line ILIKE '{hint}'" for hint in _REMOTE_HINTS)
    return f"""
    SELECT event_id, event_time, host_name, user_name, process_command_line
    FROM events_deduped
    WHERE log_product = 'windows'
      AND host_name IS NOT NULL AND host_name <> ''
      AND process_command_line IS NOT NULL
      AND ({likes})
    ORDER BY event_time
    LIMIT {int(limit)}
    """


def remote_command(command: str) -> tuple[list[str], str | None, bool]:
    """Machines a command line runs on, the account it passes, and whether a password is inline.

    Only the first 4000 characters are read, which is all the event model keeps.
    """
    text = command[:4000]
    targets: list[str] = []
    for match in _REMOTE_TARGET.finditer(text):
        value = next((group for group in match.groups() if group), None)
        if value and value.strip(".-").lower() not in {"localhost", "127.0.0.1", "."}:
            cleaned = value.strip(".-")
            if cleaned and cleaned.lower() not in (target.lower() for target in targets):
                targets.append(cleaned)
    account_match = _REMOTE_ACCOUNT.search(text)
    account = None
    if account_match:
        account = account_match.group("account").split("\\")[-1].split("@")[0] or None
    return targets, account, bool(_INLINE_PASSWORD.search(text))
