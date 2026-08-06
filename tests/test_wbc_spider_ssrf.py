"""Regression: WbcProxy.spider must reject SSRF seeds.

The pre-spider hands the seed URL to the wbc container, which fetches it
server-side. Validating only the http(s):// scheme let a caller point it at
loopback / RFC1918 / link-local / cloud-metadata / internal docker-compose
hostnames. spider() now resolves the host and rejects any non-public target
before seeding.
"""

import pytest

from rvmc.wbc import WbcProxy


class _Wbc(WbcProxy):
    def __init__(self):  # bypass the config-heavy base __init__
        self.calls: list = []

    def is_enabled(self, pid):
        return True

    def _admin_post(self, pid, path, form=None):
        self.calls.append((path, form))
        return True


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://192.168.1.10/",
        "http://10.0.0.5/",
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "https://localhost/",
        "http://[::1]/",
    ],
)
def test_spider_rejects_internal_seed(url):
    wbc = _Wbc()
    with pytest.raises(ValueError):
        wbc.spider("pid", url)
    assert wbc.calls == []  # nothing was ever seeded/fetched


def test_spider_allows_public_seed(monkeypatch):
    import rvmc.wbc as wbc_mod

    def fake_getaddrinfo(host, *a, **k):
        return [(0, 0, 0, "", ("93.184.216.34", 0))]  # a public address

    monkeypatch.setattr(wbc_mod.socket, "getaddrinfo", fake_getaddrinfo)
    wbc = _Wbc()
    out = wbc.spider("pid", "http://example.com/artwork/")
    assert out["url"] == "http://example.com/artwork/"
    assert wbc.calls  # the seed reached the crawler admin
