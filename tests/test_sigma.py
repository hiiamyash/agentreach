from pathlib import Path

import pytest

sigma = pytest.importorskip("sigma.collection")


def test_sigma_rules_parse():
    from sigma.collection import SigmaCollection

    files = sorted(Path("rules/sigma").glob("*.yml"))
    assert len(files) >= 6
    for f in files:
        coll = SigmaCollection.from_yaml(f.read_text(), collect_errors=True)
        errors = [e for r in coll.rules for e in getattr(r, "errors", [])]
        assert not errors, f"{f}: {errors}"
        assert len(coll.rules) >= 1
