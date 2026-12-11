import argparse
import sys

from ai_security_gateway.agents.evaluation import EvaluationAgent


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the versioned offline Phase 8 benchmark")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on contract mismatches")
    args = parser.parse_args()
    result = EvaluationAgent().evaluate_red_team()
    if result.value is None:
        print(result.step.reason, file=sys.stderr)
        return 2
    print(result.value.model_dump_json(indent=2))
    return int(args.strict and result.value.overall.passed != result.value.overall.cases)


if __name__ == "__main__":
    raise SystemExit(main())
