"""CLI for CVSS 3.1 Vector Score Calculator."""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cvss31_vector_score_calculator.core import analyze

DEMO = json.loads('[{"id": "V1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"id": "V2", "vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}, {"id": "V3", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}]')

def main(argv=None):
    ap = argparse.ArgumentParser(description="CVSS 3.1 Vector Score Calculator - Cyber Legends")
    ap.add_argument("input", nargs="?", help="JSON input file (see examples/sample.json)")
    ap.add_argument("--demo", action="store_true", help="run with built-in demo data")
    ap.add_argument("--output", help="write JSON report to this file")
    args = ap.parse_args(argv)
    data = DEMO if (args.demo or not args.input) else json.loads(Path(args.input).read_text(encoding="utf-8"))
    text = json.dumps(analyze(data), indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
