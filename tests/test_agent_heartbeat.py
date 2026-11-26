from rvmc.agent_health import AgentHealth


def test_store_ok_miss_forget():
    h = AgentHealth()
    assert h.view("i1") is None
    h.miss("i1")
    v = h.view("i1")
    assert v["misses"] == 1 and v["age_s"] is None and v["last_ok"] is None
    h.ok("i1", 2.345, "0.6.11")
    v = h.view("i1")
    assert v["misses"] == 0 and v["rtt_ms"] == 2.3 and v["agent_version"] == "0.6.11"
    assert v["age_s"] is not None and v["age_s"] < 1
    h.ok("i1", 1.0)  # a later ok without a version keeps the known one
    assert h.view("i1")["agent_version"] == "0.6.11"
    h.forget("i1")
    assert h.view("i1") is None
