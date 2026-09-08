"""`docker logs` returns stdout and stderr as two separate streams.

Concatenating them put every stderr line after every stdout line, which silently reordered the log:
an error and the request that caused it landed in different halves of the view. The reader asks for
--timestamps and merges on that key instead.
"""

from types import SimpleNamespace

from rvmc.controller import ResearchController


def _reader(monkeypatch, stdout: str, stderr: str = ""):
    ctl = ResearchController.__new__(ResearchController)
    ctl.config = SimpleNamespace(docker_cmd="docker")

    def fake_run(cmd, **kw):
        assert "--timestamps" in cmd, "without timestamps there is no sort key and no clock"
        return SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)

    monkeypatch.setattr("subprocess.run", fake_run)
    return ctl


def test_streams_are_merged_chronologically(monkeypatch):
    ctl = _reader(
        monkeypatch,
        stdout="2026-09-08T10:00:01Z first\n2026-09-08T10:00:03Z third\n",
        stderr="2026-09-08T10:00:02Z second\n2026-09-08T10:00:04Z fourth\n",
    )
    out = ctl._docker_logs("c", 100).splitlines()
    assert [ln.split(" ", 1)[1] for ln in out] == ["first", "second", "third", "fourth"]


def test_unstamped_lines_are_kept_at_the_end(monkeypatch):
    """A line without a stamp (a container that writes its own bare output) must not be dropped."""
    ctl = _reader(monkeypatch, stdout="2026-09-08T10:00:01Z stamped\nbare line\n")
    out = ctl._docker_logs("c", 100).splitlines()
    assert out[0].endswith("stamped") and out[-1] == "bare line"


def test_missing_container_still_returns_a_marker(monkeypatch):
    ctl = ResearchController.__new__(ResearchController)
    ctl.config = SimpleNamespace(docker_cmd="docker")
    monkeypatch.setattr(
        "subprocess.run",
        lambda cmd, **kw: SimpleNamespace(returncode=1, stdout="", stderr="No such container: x"),
    )
    assert ctl._docker_logs("x", 10) == "(container x not running)"
