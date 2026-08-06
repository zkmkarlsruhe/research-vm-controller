"""Guest web store (research/69): IP->project fail-closed scoping, legacy-HTML
listings over real HTTP/1.0, path-traversal rejection, guest upload sanitizing."""

import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest
from vmctl_core.drive import ArtworkDrive

from rvmc.config import RvmcConfig
from rvmc.datalink import DataLinkStore
from rvmc.webstore import GuestWebStore, IpProjectResolver, parse_multipart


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
    store.store_upload = lambda pid, fn, data: dl.add(pid, fn, data, source="guest")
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


def test_parse_multipart_preserves_binary():
    payload = b"line1\r\nline2\x00\xff\r\n"  # CRLFs inside the data survive
    body, ctype = _multipart("bin.dat", payload)
    fields = parse_multipart(ctype, body)
    assert fields["file"] == ("bin.dat", payload)
    with pytest.raises(ValueError):
        parse_multipart("text/plain", b"nope")
