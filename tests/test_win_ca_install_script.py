"""The guest-side Windows CA install script: the store must be opened with the wide-string
system provider. With CERT_STORE_PROV_SYSTEM_A (9) the wide "ROOT" was read as "R" and the
CA landed in a store named "R" (seen live on XP and Win10, 2026-10-16)."""

from rvmc.controller import _WIN_CA_INSTALL_PY


def test_ca_install_opens_root_with_the_wide_system_provider():
    assert "ctypes.c_char_p(10)" in _WIN_CA_INSTALL_PY
    assert "c_char_p(9)" not in _WIN_CA_INSTALL_PY
    assert "CertCloseStore.argtypes" in _WIN_CA_INSTALL_PY  # 64-bit handle
    compile(_WIN_CA_INSTALL_PY, "ca_install", "exec")


def test_guest_scripts_run_on_python_25():
    """win98's agent runs Python 2.5: no json module (2026-10-16: exit 1, audited as ok)."""
    from rvmc.controller import _WIN_SECURE_PROTOCOLS_PY

    for src in (_WIN_CA_INSTALL_PY, _WIN_SECURE_PROTOCOLS_PY):
        assert "json" not in src and "with " not in src
        assert "RVMC_OK" in src
        compile(src, "guest", "exec")
