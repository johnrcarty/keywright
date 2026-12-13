"""Broker-only provisioning configuration. Mail clients never need provider credentials."""
from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx
from cryptography.fernet import Fernet

from .config import settings

_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def cipher(scope: str) -> Fernet:
    key = hashlib.sha256(b"keywright:email:v1\0" + scope.encode() + b"\0" + settings.secret_key()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


class Rejected(Exception):
    """A definitive rejection, not a timeout or an ambiguous response."""


def _mxroute_headers(config: dict) -> dict:
    return {"X-Server": config["email_host"], "X-Username": config["token_id"],
            "X-API-Key": cipher("provider").decrypt(config["sealed_api_key"].encode()).decode()}


async def _mxroute_create(config: dict, local: str, password: str) -> None:
    url = f"https://api.mxroute.com/domains/{config['email_domain']}/email-accounts"
    async with httpx.AsyncClient(timeout=15, follow_redirects=False, trust_env=False) as client:
        response = await client.post(url, headers=_mxroute_headers(config),
                                     json={"username": local, "password": password})
    if response.status_code in (400, 401, 403, 404, 409, 422, 429):
        raise Rejected(f"Provider rejected creation (HTTP {response.status_code}). Check the domain, key and address.")
    if response.status_code != 201 or (response.content and response.json().get("success") is False):
        raise ValueError("Unconfirmed creation")


async def _mxroute_probe(config: dict) -> bool:
    domain = config["email_domain"]
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
        response = await client.get(f"https://api.mxroute.com/domains/{domain}", headers=_mxroute_headers(config))
    if response.status_code != 200:
        return False
    result = response.json()
    data = result.get("data") or {}
    return result.get("success") is True and data.get("domain") == domain and data.get("mail_hosting") is True


@dataclass(frozen=True)
class Provider:
    label: str
    account_label: str
    account_pattern: str
    create: Callable[[dict, str, str], Awaitable[None]]
    probe: Callable[[dict], Awaitable[bool]]


# Only the provisioning adapter knows the provider's API. Inbox access uses standard IMAP.
PROVIDERS = {
    "mxroute": Provider("MXroute", "DirectAdmin username", r"[A-Za-z0-9_]{1,16}(?:\|[A-Za-z0-9_]{1,16})?",
                        _mxroute_create, _mxroute_probe),
}


async def probe(config: dict) -> tuple[bool, str]:
    try:
        verified = await PROVIDERS[config["email_provider"]].probe(config)
    except Exception:  # noqa: BLE001 - do not reflect provider response bodies or credentials
        verified = False
    if verified:
        return True, "Domain and API access verified. IMAP is checked when a mailbox is created."
    return False, "Could not verify mail hosting. Check the domain, server and API permissions."


def configure(config: dict, provider: str, domain: str, host: str, username: str, api_key: str) -> None:
    if provider not in PROVIDERS:
        raise ValueError("Unknown email provider.")
    identity = {"email_provider": provider, "email_domain": domain.strip().lower(),
                "email_host": host.strip().lower(), "token_id": username.strip()}
    for value in (identity["email_domain"], identity["email_host"]):
        if (len(value) > 253 or "." not in value or value.rsplit(".", 1)[1].isdigit()
                or not all(_DNS_LABEL.fullmatch(label) for label in value.split("."))):
            raise ValueError("Enter a domain and server hostname without ports or paths.")
    adapter = PROVIDERS[provider]
    if not re.fullmatch(adapter.account_pattern, identity["token_id"]):
        raise ValueError(f"Enter a valid {adapter.account_label}.")
    if config.get("sealed_api_key") and any(config[k] != v for k, v in identity.items()):
        raise ValueError("Use a new resource to change the email server, account or domain.")
    if api_key:
        if not re.fullmatch(r"[!-~]{1,1024}", api_key):
            raise ValueError("Enter the complete API key without whitespace.")
        config["sealed_api_key"] = cipher("provider").encrypt(api_key.encode()).decode()
    if not config.get("sealed_api_key"):
        raise ValueError("An API key is required.")
    config.update(adapter="email", **identity)
    config.pop("url", None)
    config.pop("headers", None)
