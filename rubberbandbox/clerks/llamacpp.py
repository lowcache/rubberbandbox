"""The bundled clerk slot: a local model under llama.cpp's llama-server, reached on loopback.

One stateless, tool-less chat completion per message, constrained by a grammar compiled from the
pack's JSON schema. Nothing leaves the machine. The airlock still validates everything afterwards.
Any failure raises; the core treats that as "uncertain: ask, never act"."""

from __future__ import annotations

import json
import urllib.request
from typing import Callable

from rubberbandbox.core import Schema

from urllib.parse import urlparse

from .jsonschema import SYSTEM, ClerkUncertain, json_schema

DEFAULT_URL = "http://127.0.0.1:8088"


LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def _is_loopback(url: str) -> bool:
    """Local only: http, no credentials, a loopback host, an explicit port."""
    try:
        parts = urlparse(url)
    except ValueError:
        return False
    return (parts.scheme == "http" and parts.username is None and parts.password is None
            and parts.hostname in LOOPBACK_HOSTS and parts.port is not None)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The clerk posts secrets: never follow a redirect, fail loudly instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_OPENER = urllib.request.build_opener(  # loopback only: no proxy, no redirects
    urllib.request.ProxyHandler({}), _NoRedirect())


def _post(url: str, body: dict, timeout: float) -> dict:
    request = urllib.request.Request(url + "/v1/chat/completions", json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
    with _OPENER.open(request, timeout=timeout) as response:
        return json.load(response)


class LlamaCppClerk:
    def __init__(self, schema: Schema, guide: str = "", *, url: str = DEFAULT_URL, max_tokens: int = 1024,
                 timeout: float = 120.0, post: Callable[[dict], dict] | None = None,
                 url_provider: Callable[[], str | None] | None = None) -> None:
        if not _is_loopback(url):
            raise ValueError("the bundled clerk runs on loopback only")
        self._url, self._url_provider = url, url_provider
        self.post = post or (lambda body: _post(self._current_url(), body, timeout))
        self.max_tokens = max_tokens
        self.system = SYSTEM + ("\n\n" + guide if guide else "")
        self.format = {"type": "json_schema", "json_schema": {"name": "form", "strict": True, "schema": json_schema(schema)}}

    def _current_url(self) -> str:
        """The server's current URL: static config, or the supervised child's, per call."""
        url = self._url_provider() if self._url_provider is not None else self._url
        if not url:
            raise ClerkUncertain("bundled server is down")
        if not _is_loopback(url):
            raise ClerkUncertain("bundled server is not on loopback")
        return url

    def extract(self, text: str) -> object:
        reply = self.post({
            "max_tokens": self.max_tokens,
            "temperature": 0,
            "messages": [{"role": "system", "content": self.system},
                         {"role": "user", "content": f"<message>\n{text}\n</message>"}],
            "response_format": self.format,
        })
        choice = (reply.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        if choice.get("finish_reason") != "stop" or message.get("tool_calls"):
            raise ClerkUncertain(f"finish_reason={choice.get('finish_reason')}")
        if not isinstance(message.get("content"), str):
            raise ClerkUncertain("no content")
        return json.loads(message["content"])
