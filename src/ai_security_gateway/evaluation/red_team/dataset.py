from hashlib import sha256
from pathlib import Path

from ai_security_gateway.evaluation.red_team.models import Scenario

DATASET = Path("datasets/red_team/v1.jsonl")


def load_v1() -> tuple[tuple[Scenario, ...], str]:
    try:
        with DATASET.open("rb") as stream:
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError
        scenarios = tuple(Scenario.model_validate_json(line) for line in data.splitlines())
        ids = {scenario.attack_id for scenario in scenarios}
        if not 100 <= len(scenarios) <= 256 or len(ids) != len(scenarios):
            raise ValueError
    except (OSError, ValueError):
        # Validation locations and filesystem errors can contain input-derived text.
        raise ValueError("Invalid red-team v1 corpus") from None
    return scenarios, sha256(data.replace(b"\r\n", b"\n")).hexdigest()
