"""Failure propagation tests for domain_to_subdomains (#229): when neither
subfinder nor crt.sh could be queried, the scan must not look like an empty,
successful one."""

import pytest

from flowsint_enrichers.domain.to_subdomains import SubdomainEnricher
from flowsint_types.domain import Domain

MODULE = "flowsint_enrichers.domain.to_subdomains"


class _FakeSubfinder:
    def __init__(self, mapping=None, failing=()):
        self._mapping = mapping or {}
        self._failing = set(failing)

    def launch(self, domain, args=None):
        if domain in self._failing:
            raise RuntimeError(f"docker error for {domain}")
        return list(self._mapping.get(domain, []))


class _FakeResponse:
    def __init__(self, entries):
        self._entries = entries

    def raise_for_status(self):
        return None

    def json(self):
        return self._entries


def _crtsh_down(*args, **kwargs):
    raise ConnectionError("crt.sh unreachable")


def _enricher():
    return SubdomainEnricher(sketch_id="s", scan_id="t", graph_service=None)


@pytest.mark.asyncio
async def test_scan_raises_when_no_source_works(monkeypatch):
    fake = _FakeSubfinder(failing={"example.com"})
    monkeypatch.setattr(f"{MODULE}.SubfinderTool", lambda: fake)
    monkeypatch.setattr(f"{MODULE}.requests.get", _crtsh_down)

    with pytest.raises(RuntimeError, match="Subdomain lookup failed"):
        await _enricher().scan([Domain(domain="example.com")])


@pytest.mark.asyncio
async def test_scan_raises_when_subfinder_cannot_start_and_crtsh_fails(
    monkeypatch,
):
    def _broken_subfinder():
        raise RuntimeError("Failed to connect to Docker daemon")

    monkeypatch.setattr(f"{MODULE}.SubfinderTool", _broken_subfinder)
    monkeypatch.setattr(f"{MODULE}.requests.get", _crtsh_down)

    with pytest.raises(RuntimeError, match="Failed to connect to Docker daemon"):
        await _enricher().scan([Domain(domain="example.com")])


@pytest.mark.asyncio
async def test_scan_falls_back_to_crtsh_when_subfinder_fails(monkeypatch):
    fake = _FakeSubfinder(failing={"example.com"})
    monkeypatch.setattr(f"{MODULE}.SubfinderTool", lambda: fake)
    monkeypatch.setattr(
        f"{MODULE}.requests.get",
        lambda *a, **k: _FakeResponse([{"name_value": "www.example.com"}]),
    )

    results = await _enricher().scan([Domain(domain="example.com")])
    assert results == [{"domain": "example.com", "subdomains": ["www.example.com"]}]


@pytest.mark.asyncio
async def test_scan_empty_subfinder_answer_is_not_a_failure(monkeypatch):
    fake = _FakeSubfinder(mapping={})
    monkeypatch.setattr(f"{MODULE}.SubfinderTool", lambda: fake)
    monkeypatch.setattr(f"{MODULE}.requests.get", _crtsh_down)

    results = await _enricher().scan([Domain(domain="example.com")])
    assert results == [{"domain": "example.com", "subdomains": []}]


@pytest.mark.asyncio
async def test_scan_keeps_partial_results_when_some_domains_fail(monkeypatch):
    fake = _FakeSubfinder(
        mapping={"example.com": ["www.example.com"]}, failing={"example.org"}
    )
    monkeypatch.setattr(f"{MODULE}.SubfinderTool", lambda: fake)
    monkeypatch.setattr(f"{MODULE}.requests.get", _crtsh_down)

    results = await _enricher().scan(
        [Domain(domain="example.com"), Domain(domain="example.org")]
    )
    assert results == [{"domain": "example.com", "subdomains": ["www.example.com"]}]
