"""Decide when user names from different log sources name the same account.

Windows logs name an account as "alex" or "CONTOSO\\alex", while Entra ID and Microsoft
365 name it "alex@contoso.com". Each form is reduced to one key so alerts from on-premises
and cloud sources can join one chain.

The reduction is deliberately narrow. A user principal name loses its domain only when the
domain belongs to the organization, so "alex@partner.com" never joins "alex". Machine
accounts, built-in accounts and Windows service identities keep their full name, because
the same built-in name exists on every host and in every tenant. Accounts whose on-premises
name differs from their cloud name are linked only through explicit aliases.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

# Names Windows and Entra give to accounts that exist everywhere; linking them by name
# would join unrelated hosts and tenants.
_BUILTIN = frozenset(
    {
        "administrator",
        "admin",
        "guest",
        "krbtgt",
        "system",
        "local service",
        "network service",
        "anonymous logon",
        "defaultaccount",
        "wdagutilityaccount",
        "root",
        "-",
    }
)
_SERVICE_DOMAINS = frozenset({"nt authority", "nt service", "window manager", "font driver host", "iis apppool"})
_UPN = re.compile(r"([^@\s\\]{1,128})@([a-z0-9][a-z0-9.-]{0,252})")
_DOMAIN = re.compile(r"[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+")


def valid_domain(value: str) -> bool:
    return len(value) <= 253 and _DOMAIN.fullmatch(value) is not None


class IdentityResolver:
    """Map a user name to the key that every name of the same account shares."""

    def __init__(self, domains: Iterable[str] = (), aliases: Mapping[str, str] | None = None) -> None:
        self.domains = frozenset(item.strip().lower().rstrip(".") for item in domains if item and item.strip())
        self._aliases: dict[str, str] = {}
        for alias, target in (aliases or {}).items():
            self._aliases[self._base(alias)] = self._base(target)

    def user_key(self, name: str) -> str:
        base = self._base(name)
        return self._aliases.get(base, base)

    def _base(self, name: str) -> str:
        value = name.strip().lower()
        if "\\" in value:
            domain, _, account = value.partition("\\")
            if domain in _SERVICE_DOMAINS or not _linkable(account):
                return value
            return account
        match = _UPN.fullmatch(value)
        if match:
            local, domain = match.group(1), match.group(2).rstrip(".")
            if domain in self.domains and _linkable(local):
                return local
        return value


def _linkable(account: str) -> bool:
    return bool(account) and not account.endswith("$") and account not in _BUILTIN and "\\" not in account
