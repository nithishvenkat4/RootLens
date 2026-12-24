from rootlens.core import Simulator, Audit, RootLens

def test_database_diagnosis():
    s=Simulator(); a=Audit(); s.trigger("database")
    for _ in range(12): s.generate()
    r=RootLens(s,a).investigate()
    assert "Database" in r["root_cause"]
    assert r["anomalies"]
    assert all(x["read_only"] for x in a.list())

def test_memory_diagnosis():
    s=Simulator(); a=Audit(); s.trigger("memory")
    for _ in range(14): s.generate()
    r=RootLens(s,a).investigate()
    assert "Memory" in r["root_cause"]

def test_deployment_diagnosis():
    s=Simulator(); a=Audit(); s.trigger("deployment")
    for _ in range(12): s.generate()
    r=RootLens(s,a).investigate()
    assert "deployment" in r["root_cause"].lower() or "application" in r["root_cause"].lower()
