"""Issuer adapters: verify and revoke a leaked credential quietkey does not manage,
with the service that issued it. Only GitHub for now.

GitHub documents both calls:
  - liveness:   GET  https://api.github.com/user        (200 = live, 401 = not valid)
  - revocation: POST https://api.github.com/credentials/revoke  {"credentials": [...]}
    unauthenticated, up to 1000 per request, 60 requests/hour, irreversible, and
    "credential owners will be notified". Accepts ghp_, github_pat_, gho_, ghu_, ghr_
    (not ghs_ server-to-server tokens).

Secret values only ever go to the issuer's own API host, and the policy gate checks
that host against the egress allowlist on every call. Off unless enabled
(`--github verify|revoke`); tests and scenarios use FakeGitHub, never the network.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Protocol

API_HOST = "api.github.com"
API_VERSION = "2026-03-10"
_FORMAT = re.compile(r"^(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})$")
REVOCABLE_PREFIXES = ("ghp_", "github_pat_", "gho_", "ghu_", "ghr_")


@dataclass
class HttpResponse:
    status: int
    body: bytes = b""


Transport = Callable[[str, str, dict, bytes | None], HttpResponse]


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None) -> HttpResponse:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return HttpResponse(r.status, r.read())
    except urllib.error.HTTPError as e:
        return HttpResponse(e.code, e.read() or b"")


class Issuer(Protocol):
    name: str
    host: str

    def matches(self, value: str) -> bool: ...
    def can_revoke(self, value: str) -> bool: ...
    def verify(self, value: str) -> str: ...  # "live" | "not_valid" | "error:<detail>"
    def revoke(self, values: list[str]) -> str: ...  # "accepted" | "error:<detail>"


@dataclass
class GitHubIssuer:
    transport: Transport = urllib_transport
    name: str = "github"
    host: str = API_HOST

    def matches(self, value: str) -> bool:
        return bool(_FORMAT.match(value))

    def can_revoke(self, value: str) -> bool:
        return value.startswith(REVOCABLE_PREFIXES)

    def _headers(self) -> dict:
        return {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "quietkey-leak-responder"}

    def verify(self, value: str) -> str:
        r = self.transport("GET", f"https://{self.host}/user",
                           {**self._headers(), "Authorization": f"Bearer {value}"}, None)
        if r.status == 200:
            return "live"
        if r.status == 401:
            return "not_valid"
        return f"error:http {r.status}"

    def revoke(self, values: list[str]) -> str:
        r = self.transport("POST", f"https://{self.host}/credentials/revoke",
                           {**self._headers(), "Content-Type": "application/json"},
                           json.dumps({"credentials": values}).encode())
        if r.status == 202:
            return "accepted"
        return f"error:http {r.status}"


@dataclass
class FakeGitHub:
    """In-process stand-in for api.github.com, for tests and scenarios."""

    live: set[str] = field(default_factory=set)
    revoked: set[str] = field(default_factory=set)
    calls: list[tuple[str, str]] = field(default_factory=list)  # (method, path); never values

    def __call__(self, method: str, url: str, headers: dict, body: bytes | None) -> HttpResponse:
        path = url.split(API_HOST, 1)[-1]
        self.calls.append((method, path))
        if method == "GET" and path == "/user":
            tok = headers.get("Authorization", "").removeprefix("Bearer ")
            ok = tok in self.live and tok not in self.revoked
            return HttpResponse(200 if ok else 401, b'{"login":"octo-sandbox"}' if ok else b"{}")
        if method == "POST" and path == "/credentials/revoke":
            if headers.get("Authorization"):
                return HttpResponse(403)  # the docs: authenticated requests get 403
            creds = json.loads(body or b"{}").get("credentials", [])
            if not creds or len(creds) > 1000:
                return HttpResponse(422)
            self.revoked |= {c for c in creds if c in self.live}
            return HttpResponse(202, b"{}")
        return HttpResponse(404)
