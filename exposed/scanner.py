"""Probe a site for exposed paths, politely (rate-limited, sequential)."""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from urllib.parse import urljoin

from . import __version__
from .core import Hit, Probe, Target, is_hit, sort_hits
from .wordlist import PATHS

USER_AGENT = f"exposed/{__version__} (+https://github.com/DaLvEn-Al-Qahtani/exposed)"
BODY_SAMPLE = 2048


def _ssl_context(insecure: bool) -> ssl.SSLContext:
    try:
        import truststore  # type: ignore
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def normalize_base(target: str) -> str:
    url = target if "://" in target else "https://" + target
    return url if url.endswith("/") else url + "/"


@dataclass
class ScanResult:
    base: str
    hits: list[Hit] = field(default_factory=list)
    probed: int = 0
    errors: list[str] = field(default_factory=list)


def _targets(categories: set[str] | None) -> list[Target]:
    return [Target(p, c, s, cf) for (p, c, s, cf) in PATHS
            if not categories or c in categories]


class Scanner:
    def __init__(self, base: str, timeout: float = 12.0, insecure: bool = False,
                 delay: float = 0.4, headers: dict | None = None):
        self.base = normalize_base(base)
        self.timeout = timeout
        self.delay = delay
        self.ctx = _ssl_context(insecure)
        self.extra = headers or {}
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ctx))

    def _fetch(self, url: str) -> Probe:
        req = urllib.request.Request(url, method="GET", headers={
            "User-Agent": USER_AGENT, "Accept": "*/*", **self.extra})
        probe = Probe(Target("", "", "", None), url)
        try:
            resp = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as err:
            resp = err
        except Exception as exc:  # noqa: BLE001
            probe.error = str(exc)
            return probe
        with resp:
            body = resp.read(BODY_SAMPLE)
        probe.status = getattr(resp, "status", None)
        probe.content_type = resp.headers.get("Content-Type", "")
        probe.length = int(resp.headers.get("Content-Length") or len(body))
        probe.body_sample = body.decode("utf-8", "replace")
        return probe

    def _soft_404_sample(self) -> str:
        """Fetch a path that should not exist, to learn the site's 'not found' body."""
        probe = self._fetch(urljoin(self.base, f"exposed-404-{uuid.uuid4().hex}.nope"))
        return probe.body_sample if probe.status in (200, 206) else ""

    def run(self, categories: set[str] | None = None) -> ScanResult:
        result = ScanResult(self.base)
        soft404 = self._soft_404_sample()
        for i, target in enumerate(_targets(categories)):
            if i:
                time.sleep(self.delay)
            probe = self._fetch(urljoin(self.base, target.path))
            probe.target = target
            result.probed += 1
            if probe.error:
                result.errors.append(f"{target.path}: {probe.error}")
                continue
            hit = is_hit(probe, soft404)
            if hit:
                result.hits.append(hit)
        result.hits = sort_hits(result.hits)
        return result
