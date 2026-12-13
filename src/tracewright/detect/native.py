"""Detections aimed at agent-speed and cloud-control-plane intrusion patterns.

Thresholds are heuristics. They are documented in docs/detections.md and will both
miss slow operators and fire on legitimate automation.
"""

from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime

from tracewright.models import Entity, stable_id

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


def cadence_sql() -> str:
    return """
    WITH base AS (
        SELECT source_ip AS entity, event_time
        FROM events
        WHERE source_ip IS NOT NULL AND source_ip <> ''
          AND event_category IN ('web', 'authentication', 'iam', 'cloud')
          AND log_service NOT IN ('dns', 'heartbeat', 'metrics', 'syslog', 'flow')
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
    HAVING count(*) >= 12
       AND date_diff('second', min(event_time), max(event_time)) BETWEEN 5 AND 60
       AND median(CASE WHEN gap_ms IS NOT NULL THEN gap_ms END) BETWEEN 0 AND 1200
    """


def web_spray_sql() -> str:
    return _sessions(
        entity="source_ip",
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
        having="count(*) >= 30 AND date_diff('minute', min(event_time), max(event_time)) <= 10",
    )


def auth_spray_spread_sql() -> str:
    """Failures from one address across several accounts, even when no 15 minute burst hits 20."""
    return _sessions(
        entity="source_ip",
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
        having="count(*) >= 25 AND count(DISTINCT user_name) >= 3",
    )


def key_vault_sql() -> str:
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
        having="count(*) >= 2",
    )


def storage_read_sql() -> str:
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
        having="count(*) >= 4",
    )


def auth_spray_sql() -> str:
    return _sessions(
        entity="source_ip",
        where=f"""event_category = 'authentication'
          AND event_outcome = 'failure'
          AND coalesce(event_code, '') NOT IN {_INTERRUPTS}
          AND source_ip IS NOT NULL AND source_ip <> ''""",
        gap_minutes=15,
        extra=", user_name",
        select=(
            "entity, count(*) AS n, count(DISTINCT user_name) AS users, min(event_time) AS t0, max(event_time) AS t1"
        ),
        having="count(*) >= 20 AND date_diff('minute', min(event_time), max(event_time)) <= 60",
    )


def credential_burst_sql() -> str:
    return _sessions(
        entity="coalesce(nullif(user_name, ''), source_ip)",
        table="events_deduped",
        where=_CRED,
        gap_minutes=15,
        extra=", source_ip, user_name",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(source_ip) AS source_ip, any_value(user_name) AS user_name""",
        having="count(*) >= 8",
    )


def token_reuse_sql() -> str:
    return _sessions(
        entity="token_hash",
        table="events_deduped",
        where="token_hash IS NOT NULL AND token_hash <> '' AND source_ip IS NOT NULL AND source_ip <> ''",
        gap_minutes=360,
        extra=", source_ip, user_name",
        select="""entity, count(DISTINCT source_ip) AS ips, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name""",
        having="count(DISTINCT source_ip) >= 2",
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
    return f"""
    WITH marked AS (
        SELECT
            coalesce(nullif(user_name, ''), nullif(source_ip, ''), host_name) AS entity,
            CASE
                WHEN nullif(user_name, '') IS NOT NULL THEN 'user'
                WHEN nullif(source_ip, '') IS NOT NULL THEN 'ip'
                ELSE 'host'
            END AS entity_type,
            event_time,
            {_CLASS} AS class
        FROM events_deduped
    ),
    kept AS (
        SELECT * FROM marked WHERE entity IS NOT NULL AND class IS NOT NULL
    ),
    ordered AS (
        SELECT entity, entity_type, event_time, class,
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
        SELECT entity, entity_type, event_time, class,
               sum(new_session) OVER (PARTITION BY entity, entity_type ORDER BY event_time) AS sess_id
        FROM ordered
    ),
    firsts AS (
        SELECT entity, entity_type, sess_id, class, min(event_time) AS t0, max(event_time) AS t1
        FROM sess
        GROUP BY 1, 2, 3, 4
    )
    SELECT entity, entity_type, sess_id,
           string_agg(class, '>' ORDER BY t0) AS seq,
           min(t0) AS t0,
           max(t1) AS t1,
           count(*) AS classes
    FROM firsts
    GROUP BY 1, 2, 3
    HAVING count(*) >= 2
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
    tickets are what every client asks for, so it takes ten distinct services in one
    session before AES requests alone look like roasting.
    """
    return _sessions(
        entity="user_name",
        table="events_deduped",
        where="""event_code = '4769'
          AND event_outcome = 'success'
          AND user_name IS NOT NULL AND user_name <> ''
          AND NOT ends_with(coalesce(service_name, ''), '$')
          AND lower(coalesce(service_name, '')) NOT LIKE 'krbtgt%'""",
        gap_minutes=10,
        extra=""", service_name, source_ip, host_name,
            json_extract_string(extra, '$.TicketEncryptionType') IN ('0x17', '0x18') AS rc4""",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               entity AS user_name, any_value(source_ip) AS source_ip, any_value(host_name) AS host_name,
               count(DISTINCT service_name) || ' services, '
                 || count(DISTINCT service_name) FILTER (WHERE rc4) || ' with RC4 tickets' AS detail""",
        having="""count(DISTINCT service_name) FILTER (WHERE rc4) >= 5
               OR count(DISTINCT service_name) >= 10""",
    )


def mfa_fatigue_sql() -> str:
    """Repeated MFA denials or timeouts for one user (T1621).

    Four failures alone are enough. Three are enough when the same user then signs in
    from the same address within ten minutes, because that is the push that got through.
    """
    failures = _sessions(
        entity="user_name",
        table="events_deduped",
        where="""event_category = 'authentication'
          AND event_code IN ('500121', '50158')
          AND user_name IS NOT NULL AND user_name <> ''""",
        gap_minutes=20,
        extra=", source_ip",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               entity AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name""",
        having="count(*) >= 3",
    )
    return f"""
    WITH f AS ({failures}),
    ok AS (
        SELECT user_name, source_ip, event_time FROM events_deduped
        WHERE event_category = 'authentication' AND event_outcome = 'success'
          AND user_name IS NOT NULL AND user_name <> ''
    ),
    joined AS (
        SELECT f.*, min(ok.event_time) AS approved_at
        FROM f LEFT JOIN ok
          ON ok.user_name = f.user_name
         AND ok.source_ip IS NOT DISTINCT FROM f.source_ip
         AND ok.event_time > f.t1
         AND ok.event_time <= f.t1 + INTERVAL 10 MINUTE
        GROUP BY ALL
    )
    SELECT entity, n, t0, coalesce(approved_at, t1) AS t1, user_name, source_ip, host_name,
        n || ' MFA failures'
          || CASE WHEN approved_at IS NOT NULL THEN ', then a sign-in from the same address' ELSE '' END AS detail
    FROM joined
    WHERE n >= 4 OR approved_at IS NOT NULL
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


def graph_enumeration_sql() -> str:
    """Broad read-only directory enumeration by one identity at any pace (T1087.004).

    Either four object types, or two types read 200 times. The last column says whether
    the address had successful sign-ins on two earlier days, which an admin export from
    the office does and a stolen token used from elsewhere usually does not.
    """
    sessions = _sessions(
        entity="coalesce(nullif(user_id, ''), nullif(user_name, ''), source_ip) || '|' || coalesce(source_ip, '')",
        table="events_deduped",
        where=f"""log_service = 'graph'
          AND upper(coalesce(http_method, 'GET')) = 'GET'
          AND {_GRAPH_ROOT} IN ('users', 'groups', 'serviceprincipals', 'applications',
                                'directoryroles', 'rolemanagement', 'devices', 'domains',
                                'organization', 'sites', 'policies')""",
        gap_minutes=10,
        extra=f", user_name, source_ip, {_GRAPH_ROOT} AS root",
        select="""entity, count(*) AS n, min(event_time) AS t0, max(event_time) AS t1,
               any_value(user_name) AS user_name, any_value(source_ip) AS source_ip, NULL AS host_name,
               count(DISTINCT root) || ' directory object types read' AS detail""",
        having="""(count(*) >= 100 AND count(DISTINCT root) >= 4)
               OR (count(*) >= 200 AND count(DISTINCT root) >= 2)""",
    )
    return f"""
    WITH s AS ({sessions}),
    seen AS (
        SELECT source_ip, CAST(event_time AS DATE) AS day FROM events
        WHERE event_category = 'authentication' AND event_outcome = 'success'
          AND source_ip IS NOT NULL AND source_ip <> ''
        GROUP BY ALL
    )
    SELECT s.*, (
        SELECT count(*) FROM seen WHERE seen.source_ip = s.source_ip AND seen.day < CAST(s.t0 AS DATE)
    ) >= 2 AS established
    FROM s
    """


def distributed_spray_sql() -> str:
    """One spray split across many public addresses, each trying a few accounts (T1110.003).

    Only addresses that never sign in successfully count, and each must fail for at least
    3 accounts in the same episode. A person who mistypes on a phone fails for one account
    from that address. Private addresses are left to the per-address analytics.
    """
    return f"""
    WITH good AS (
        SELECT DISTINCT source_ip FROM events
        WHERE event_category = 'authentication' AND event_outcome = 'success'
          AND source_ip IS NOT NULL AND source_ip <> ''
    ),
    f AS (
        SELECT event_time, user_name, source_ip
        FROM events_deduped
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
    kept AS (
        SELECT sess.* FROM sess JOIN per_address USING (sess_id, source_ip)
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
    """Process starts of PowerShell with an encoded command, for decoding in Python."""
    return """
    SELECT event_id, event_time, host_name, user_name, process_command_line, parent_process_name
    FROM events_deduped
    WHERE process_command_line IS NOT NULL
      AND regexp_matches(lower(process_command_line), '(powershell|pwsh)')
      AND regexp_matches(lower(process_command_line), '(^|\\s)[-/]e[a-z]*\\s+[a-z0-9+/=]{8,}')
    ORDER BY host_name, event_time
    """


_PS_FLAG = re.compile(r"(?:^|\s)[-/](e|ec|en[a-z]*)\s+([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
_PS_DOWNLOAD = re.compile(
    r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|"
    r"start-bitstransfer|invoke-restmethod|\birm\b",
    re.IGNORECASE,
)
_PS_EXECUTE = re.compile(
    r"\biex\b|invoke-expression|reflection\.assembly|::load\(|start-process|\.invoke\(",
    re.IGNORECASE,
)
_PS_HIDDEN = re.compile(r"(^|\s)[-/]w[a-z]*\s+h(idden)?\b", re.IGNORECASE)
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


def encoded_powershell_reasons(command_line: str, parent: str | None) -> list[str]:
    """Why an encoded PowerShell start looks malicious. Empty when it does not."""
    script = decode_encoded_command(command_line)
    if script is None:
        return []
    reasons: list[str] = []
    parent_name = (parent or "").strip().lower().rsplit("\\", 1)[-1]
    if parent_name in _PS_RISKY_PARENTS:
        reasons.append(f"started by {parent_name}")
    download = bool(_PS_DOWNLOAD.search(script))
    execute = bool(_PS_EXECUTE.search(script))
    hidden = bool(_PS_HIDDEN.search(command_line) or _PS_HIDDEN.search(script))
    if download and execute:
        reasons.append("downloads and runs code")
    elif download and hidden:
        reasons.append("downloads in a hidden window")
    elif execute and "frombase64string" in script.lower():
        reasons.append("decodes and runs a second payload")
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
