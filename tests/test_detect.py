from agentreach.detect.engine import detect
from agentreach.remediate.cloudtrail import load_records
from lab.scenarios import build_demo


def test_demo_attack_is_detected(tmp_path):
    build_demo(tmp_path)
    baseline = load_records([tmp_path / "trail" / "baseline"])
    attack = load_records([tmp_path / "trail" / "attack"])
    rules = {a.rule for a in detect(baseline, attack)}
    assert {"AR-D001", "AR-D002", "AR-D003", "AR-D004", "AR-D005", "AR-D006", "AR-D007"} <= rules


def test_baseline_is_quiet(tmp_path):
    build_demo(tmp_path)
    days = sorted((tmp_path / "trail" / "baseline").glob("*.json"))
    alerts = detect(load_records(days[:6]), load_records(days[6:]))
    assert alerts == []  # a normal day raises nothing
