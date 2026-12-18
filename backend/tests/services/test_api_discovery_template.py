"""Template parity with the policy-agent (`shared/api-discovery-template-parity.json`)."""

import json
from pathlib import Path

import pytest
from app.services.api_armor_paths import discovery_template

FIXTURE = Path(__file__).resolve().parents[3] / "shared" / "api-discovery-template-parity.json"
CASES = json.loads(FIXTURE.read_text())


@pytest.mark.parametrize("case", CASES, ids=[c["path"] or "<empty>" for c in CASES])
def test_template_matches_shared_fixture(case):
    assert discovery_template(case["path"]) == case["template"]


def test_long_template_is_truncated_on_char_boundary():
    out = discovery_template("/" + "é" * 400)
    assert len(out.encode("utf-8")) <= 256
    assert out.startswith("/é")
