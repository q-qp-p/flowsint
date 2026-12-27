"""Failure propagation tests for domain_to_tls (#229): an httpx that never ran
must not look like an empty, successful scan."""

import pytest

from flowsint_enrichers.domain.to_ssl import DomainToTLS
from flowsint_types.domain import Domain


class _FakeHttpx:
    def __init__(self, failing=()):
        self._failing = set(failing)

    def launch(self, target, args=None):
        if target in self._failing:
            raise RuntimeError(f"docker error for {target}")
        return [
            {
                "url": f"https://{target}",
                "title": "Example",
                "content_type": "text/html",
                "status_code": 200,
            }
        ]


@pytest.mark.asyncio
async def test_scan_raises_when_httpx_cannot_start(monkeypatch):
    def _broken_httpx():
        raise RuntimeError("Failed to connect to Docker daemon")

    monkeypatch.setattr("flowsint_enrichers.domain.to_ssl.HttpxTool", _broken_httpx)

    enricher = DomainToTLS(sketch_id="s", scan_id="t", graph_service=None)

    with pytest.raises(RuntimeError, match="Failed to initialize httpx"):
        await enricher.scan([Domain(domain="example.com")])


@pytest.mark.asyncio
async def test_scan_raises_when_every_domain_fails(monkeypatch):
    fake = _FakeHttpx(failing={"example.com", "example.org"})
    monkeypatch.setattr("flowsint_enrichers.domain.to_ssl.HttpxTool", lambda: fake)

    enricher = DomainToTLS(sketch_id="s", scan_id="t", graph_service=None)

    with pytest.raises(RuntimeError, match="httpx failed for every domain"):
        await enricher.scan(
            [Domain(domain="example.com"), Domain(domain="example.org")]
        )


@pytest.mark.asyncio
async def test_scan_keeps_partial_results_when_some_domains_fail(monkeypatch):
    fake = _FakeHttpx(failing={"example.org"})
    monkeypatch.setattr("flowsint_enrichers.domain.to_ssl.HttpxTool", lambda: fake)

    enricher = DomainToTLS(sketch_id="s", scan_id="t", graph_service=None)

    results = await enricher.scan(
        [Domain(domain="example.com"), Domain(domain="example.org")]
    )
    assert [str(w.url) for w in results] == ["https://example.com/"]
