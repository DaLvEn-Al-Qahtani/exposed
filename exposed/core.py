"""Decide whether a probed path is really exposed. No network I/O here."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = ["high", "medium", "low", "info"]


@dataclass
class Target:
    path: str
    category: str
    severity: str
    confirm: object  # str | tuple[str,...] | None


@dataclass
class Probe:
    target: Target
    url: str
    status: int | None = None
    content_type: str = ""
    length: int = 0
    body_sample: str = ""
    error: str = ""


@dataclass
class Hit:
    path: str
    url: str
    category: str
    severity: str
    status: int
    reason: str
    content_type: str = ""
    length: int = 0


def _looks_html(content_type: str, body: str) -> bool:
    if "html" in content_type.lower():
        return True
    head = body[:512].lstrip().lower()
    return head.startswith(("<!doctype html", "<html")) or "<head" in head


def is_hit(probe: Probe, soft_404_sample: str = "") -> Hit | None:
    """Judge one probe. ``soft_404_sample`` is the body of a known-missing path."""
    t = probe.target
    if probe.status not in (200, 206):
        return None

    confirm = t.confirm
    if confirm is not None:
        needles = (confirm,) if isinstance(confirm, str) else tuple(confirm)
        if any(n.lower() in probe.body_sample.lower() for n in needles):
            return Hit(t.path, probe.url, t.category, t.severity, probe.status,
                       f"200 and body contains expected marker", probe.content_type, probe.length)
        return None

    # confirm is None: accept a 200 that is not an HTML page and not identical
    # to the site's soft-404 body.
    if _looks_html(probe.content_type, probe.body_sample):
        return None
    if soft_404_sample and probe.body_sample[:200] == soft_404_sample[:200]:
        return None
    return Hit(t.path, probe.url, t.category, t.severity, probe.status,
               "200 with non-HTML content", probe.content_type, probe.length)


def sort_hits(hits: list[Hit]) -> list[Hit]:
    return sorted(hits, key=lambda h: (SEVERITY_ORDER.index(h.severity), h.path))
