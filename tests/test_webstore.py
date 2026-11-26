"""Guest web store (research/69): IP->project fail-closed scoping, legacy-HTML
listings over real HTTP/1.0, path-traversal rejection, guest upload sanitizing."""

import tempfile
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest
from vmctl_core.drive import ArtworkDrive

from rvmc.config import RvmcConfig
from rvmc.datalink import DataLinkStore
from rvmc.webstore import GuestWebStore, IpProjectResolver, multipart_file


def _store(tmp_path, mapping, **cfg_over):
    """A webstore against a stub controller: drives under tmp, IP map injected,
    bound to loopback on an ephemeral port, no iptables/virsh side effects."""
    cfg = RvmcConfig(
        _env_file=None,
        state_dir=tmp_path,
        webstore_bind_ip="127.0.0.1",
        webstore_port=0,
        webstore_redirect_port80=False,
        **cfg_over,
    )
    drives = tmp_path / "drives"
    store = GuestWebStore(
        cfg,
        drive_for=lambda pid: ArtworkDrive(drives / pid),
        # 2-arg resolver (client_ip, dest_gateway); this stub scopes by client IP and
        # ignores dest, and fails closed (None) for an unknown IP.
        resolve_project=lambda ip, dest=None: mapping.get(ip),
    )
    return store, drives


@pytest.fixture
def served(tmp_path):
    """A live server whose loopback client resolves to project aw1."""
    store, drives = _store(tmp_path, {"127.0.0.1": "aw1"})
    d = ArtworkDrive.create(drives, "aw1")
    (d.datalink_dir / "files").mkdir(parents=True, exist_ok=True)
    (d.datalink_dir / "files" / "readme.txt").write_text("hello guest")
    (d.artwork_dir / "disk1").mkdir()
    (d.artwork_dir / "disk1" / "a.bin").write_bytes(b"\x00\x01legacy")
    assert store.serve()["ok"] is True
    yield store, d, f"http://127.0.0.1:{store.port}"
    store.stop()


def _get(url, method="GET"):
    req = urllib.request.Request(url, method=method)
    return urllib.request.urlopen(req, timeout=10)


# --- IP -> project resolution (fail closed) -----------------------------------
def test_resolver_maps_leases_and_fails_closed():
    insts = [
        SimpleNamespace(project_id="aw1", domain_name="d1"),
        SimpleNamespace(project_id="aw2", domain_name="d2"),
        SimpleNamespace(project_id="aw3", domain_name="dboom"),
    ]
    ips = {"d1": "192.168.122.11", "d2": "192.168.122.12"}

    def guest_ip(inst):
        if inst.domain_name == "dboom":
            raise RuntimeError("virsh exploded")  # must not sink the map
        return ips.get(inst.domain_name)

    r = IpProjectResolver(lambda: insts, guest_ip)
    assert r.resolve("192.168.122.11") == "aw1"
    assert r.resolve("192.168.122.12") == "aw2"
    assert r.resolve("192.168.122.99") is None  # unknown lease -> closed
    assert r.resolve("10.0.0.1") is None


def test_unknown_ip_gets_403_everywhere(tmp_path):
    store, drives = _store(tmp_path, {})  # nobody resolves
    ArtworkDrive.create(drives, "aw1")
    assert store.serve()["ok"] is True
    try:
        for path in ("/", "/datalink/", "/artwork/x"):
            with pytest.raises(urllib.error.HTTPError) as ei:
                _get(f"http://127.0.0.1:{store.port}{path}")
            assert ei.value.code == 403
        # POST fails closed too
        req = urllib.request.Request(
            f"http://127.0.0.1:{store.port}/upload", data=b"x", method="POST"
        )
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen(req, timeout=10)
        assert ei.value.code == 403
    finally:
        store.stop()


# --- listing HTML over real HTTP/1.0 -------------------------------------------
def test_index_lists_sections_http10(served):
    _store, _d, base = served
    resp = _get(base + "/")
    assert resp.version == 10  # HTTP/1.0 on the wire
    assert resp.headers.get("Content-Length")  # close-delimited + length
    html = resp.read().decode("iso-8859-1")
    for section in ("datalink/", "artwork/", "helpers/"):
        assert f'href="{section}"' in html
    assert "aw1" in html
    assert "<script" not in html.lower()  # no-JS promise
    assert 'enctype="multipart/form-data"' in html  # the upload form


def test_listing_and_download(served):
    _store, _d, base = served
    html = _get(base + "/datalink/").read().decode("iso-8859-1")
    assert 'href="readme.txt"' in html
    assert _get(base + "/datalink/readme.txt").read() == b"hello guest"
    # nested dir + binary file under artwork/, dir redirect gets the slash
    html = _get(base + "/artwork").read().decode("iso-8859-1")  # 302 -> /artwork/
    assert 'href="disk1/"' in html
    assert _get(base + "/artwork/disk1/a.bin").read() == b"\x00\x01legacy"
    # empty section renders, not errors
    assert "(empty)" in _get(base + "/helpers/").read().decode("iso-8859-1")
    # unknown section/file -> 404
    for path in ("/secrets/", "/datalink/nope.txt"):
        with pytest.raises(urllib.error.HTTPError) as ei:
            _get(base + path)
        assert ei.value.code == 404


def test_listing_html_generation_direct(tmp_path):
    store, drives = _store(tmp_path, {"127.0.0.1": "aw1"})
    d = ArtworkDrive.create(drives, "aw1")
    (d.artwork_dir / "with space.mov").write_bytes(b"m" * 2048)
    html = store.render_listing("aw1", "/artwork/").decode("iso-8859-1")
    assert 'href="with%20space.mov"' in html  # url-quoted link
    assert "with space.mov" in html  # display name
    assert "2.0 KB" in html
    assert 'href="../"' in html  # parent link


# --- path traversal rejection ----------------------------------------------------
def test_traversal_rejected_direct(tmp_path):
    store, drives = _store(tmp_path, {"127.0.0.1": "aw1"})
    d = ArtworkDrive.create(drives, "aw1")
    (d.path / "drive.yaml").exists()
    for raw in (
        "/artwork/../drive.yaml",  # plain dotdot
        "/artwork/%2e%2e/drive.yaml",  # url-encoded dotdot
        "/artwork/%2e%2e%2fdrive.yaml",  # encoded separator
        "/datalink/..%5c..%5cetc",  # encoded backslash
        "/artwork/sub\\..\\x",
    ):
        with pytest.raises(PermissionError):
            store.resolve("aw1", raw)


def test_symlink_escape_rejected(tmp_path):
    store, drives = _store(tmp_path, {"127.0.0.1": "aw1"})
    d = ArtworkDrive.create(drives, "aw1")
    secret = tmp_path / "secret.txt"
    secret.write_text("registry key material")
    (d.artwork_dir / "leak").symlink_to(secret)
    with pytest.raises(PermissionError):
        store.resolve("aw1", "/artwork/leak")


def test_traversal_rejected_over_http(served):
    _store, d, base = served
    assert (d.path / "drive.yaml").exists()  # the prize a traversal would win
    with pytest.raises(urllib.error.HTTPError) as ei:
        _get(base + "/artwork/%2e%2e/drive.yaml")
    assert ei.value.code == 403


# --- uploads (bonus lane back) -----------------------------------------------------
def _multipart(filename, data, field="file"):
    boundary = "xXbndXx"
    body = (
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode("latin-1")
        + data
        + f"\r\n--{boundary}--\r\n".encode()
    )
    return body, f"multipart/form-data; boundary={boundary}"


def _post(url, body, ctype):
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": ctype})
    return urllib.request.urlopen(req, timeout=10)


def test_upload_sanitizes_and_marks_source_guest(tmp_path):
    """Wired the controller way: through DataLinkStore, so the record carries
    source=guest and the sanitize is the shared uploads one."""
    store, drives = _store(tmp_path, {"127.0.0.1": "aw1"})
    ArtworkDrive.create(drives, "aw1")
    dl = DataLinkStore(lambda pid: ArtworkDrive(drives / pid).datalink_dir)
    store.store_upload = lambda pid, fn, f: dl.add_stream(pid, fn, f, source="guest")
    assert store.serve()["ok"] is True
    try:
        base = f"http://127.0.0.1:{store.port}"
        # IE-style full windows path + hostile dotdot + unsafe chars
        body, ctype = _multipart(r"C:\Docs\..\..\evil name!!.exe", b"MZpayload")
        resp = _post(base + "/upload", body, ctype)
        assert resp.status == 200
        files = {e["name"]: e for e in dl.list("aw1")}
        assert list(files) == ["evil_name_.exe"]  # sanitized, no path
        assert files["evil_name_.exe"]["source"] == "guest"
        assert dl.read("aw1", "evil_name_.exe") == b"MZpayload"
        # classic Mac path form
        body, ctype = _multipart("Macintosh HD:Desktop:art.sit", b"SIT!")
        _post(base + "/upload", body, ctype)
        assert dl.read("aw1", "art.sit") == b"SIT!"
    finally:
        store.stop()


def test_upload_limits_and_bad_form(tmp_path):
    store, drives = _store(tmp_path, {"127.0.0.1": "aw1"})
    ArtworkDrive.create(drives, "aw1")
    store.max_upload = 64  # tiny cap for the test
    assert store.serve()["ok"] is True
    try:
        base = f"http://127.0.0.1:{store.port}"
        body, ctype = _multipart("big.bin", b"x" * 512)
        with pytest.raises(urllib.error.HTTPError) as ei:
            _post(base + "/upload", body, ctype)
        assert ei.value.code == 413
        with pytest.raises(urllib.error.HTTPError) as ei:
            _post(base + "/upload", b"not multipart", "text/plain")
        assert ei.value.code == 400
    finally:
        store.stop()


def test_upload_disabled_is_403(tmp_path):
    store, drives = _store(tmp_path, {"127.0.0.1": "aw1"}, webstore_upload_enable=False)
    ArtworkDrive.create(drives, "aw1")
    assert store.serve()["ok"] is True
    try:
        body, ctype = _multipart("a.txt", b"x")
        with pytest.raises(urllib.error.HTTPError) as ei:
            _post(f"http://127.0.0.1:{store.port}/upload", body, ctype)
        assert ei.value.code == 403
    finally:
        store.stop()


def test_multipart_file_preserves_binary():
    payload = b"line1\r\nline2\x00\xff\r\n"  # CRLFs inside the data survive
    body, ctype = _multipart("bin.dat", payload)
    with tempfile.TemporaryFile() as f:
        f.write(body)
        assert multipart_file(ctype, f) == "bin.dat"
        assert f.read() == payload  # positioned at the data, truncated after it
    with tempfile.TemporaryFile() as f:
        f.write(b"nope")
        with pytest.raises(ValueError):
            multipart_file("text/plain", f)


def test_port80_redirect_goes_below_transparent_capture(tmp_path, monkeypatch):
    """A Director work: the store's :80 REDIRECT was re-inserted at position 1 on an rvmc restart,
    in front of a running instance's transparent-capture DNAT, and the work drew the store's
    folder listing. The store must land BELOW every capture rule, whatever the add order."""
    import subprocess

    store, _ = _store(tmp_path, {}, per_project_net=True)
    listing = "\n".join(
        [
            "-P PREROUTING ACCEPT",
            "-A PREROUTING -i rvmc-p20 -p tcp -m multiport --dports 80 -m comment "
            "--comment rvmc-wbc-transparent:p:work -j DNAT --to-destination 10.177.2.1:28700",
            "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
            "-A PREROUTING -i rvmc-p30 -p tcp -m multiport --dports 80 -m comment "
            "--comment rvmc-wbc-transparent:p:other -j DNAT --to-destination 10.177.3.1:28700",
        ]
    )
    calls: list[list[str]] = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        rc = 1 if "-D" in cmd else 0  # no stale copy to delete
        return subprocess.CompletedProcess(cmd, rc, stdout=listing if "-S" in cmd else "")

    monkeypatch.setattr("rvmc.webstore.subprocess.run", fake_run)
    assert store.ensure_port80_redirect()["ok"]
    insert = next(c for c in calls if "-I" in c)
    assert insert[insert.index("-I") + 2] == "4"  # just below the last capture rule (3)


def test_port80_redirect_scoped_to_project_gateway(tmp_path, monkeypatch):
    """Project nets route off-subnet via the gateway; an interface-only redirect caught every
    off-subnet :80 and an offline artwork drew the store listing. The redirect must match only
    the bridge's own (gateway) address, and the old interface-only rule is removed."""
    import subprocess

    store, _ = _store(tmp_path, {}, per_project_net=True)
    calls: list[list[str]] = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        rc = 0 if "-D" in cmd and calls.count(cmd) == 1 else (1 if "-D" in cmd else 0)
        return subprocess.CompletedProcess(cmd, rc, stdout="")

    monkeypatch.setattr("rvmc.webstore.subprocess.run", fake_run)
    assert store.ensure_port80_redirect()["ok"]
    insert = next(c for c in calls if "-I" in c)
    rule = " ".join(insert)
    assert "-i rvmc-p+ -m addrtype --dst-type LOCAL --limit-iface-in" in rule
    deleted = [" ".join(c) for c in calls if "-D" in c]
    legacy = f"-p tcp -i rvmc-p+ --dport 80 -j REDIRECT --to-ports {store.port}"
    assert any(d.endswith(legacy) for d in deleted)
