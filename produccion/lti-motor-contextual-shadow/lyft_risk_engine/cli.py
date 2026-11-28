"""Offline CLI. No network or cloud credentials are used."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from .applicability import evaluate_nvd_configurations
from .audit import compare
from .core import Policy, ValidationError, evaluate
from .kri import summarize
from .rds_v3_bridge import evaluate_v3_export


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Motor determinista Lyft/Ecobici (solo archivos locales)")
    sub = p.add_subparsers(dest="command", required=True)
    e = sub.add_parser("evaluate", help="Evalúa uno o varios casos JSON localmente")
    e.add_argument("input", type=Path)
    e.add_argument("--policy", type=Path, help="Política de prueba; opcional")
    e.add_argument("-o", "--output", type=Path, help="Salida JSON local; si se omite, stdout")
    n = sub.add_parser("nvd-match", help="Evalúa estructura AND/OR NVD original")
    n.add_argument("input", type=Path, help="JSON con cve, configurations e inventory")
    n.add_argument("-o", "--output", type=Path)
    x = sub.add_parser("diff", help="Comparación antes/después de dos evaluaciones")
    x.add_argument("before", type=Path)
    x.add_argument("after", type=Path)
    x.add_argument("-o", "--output", type=Path)
    k = sub.add_parser("kri", help="Genera indicadores conservadores a partir de resultados validados")
    k.add_argument("input", type=Path, help="JSON con evaluations, assets, discoveries y as_of")
    k.add_argument("-o", "--output", type=Path)
    v3 = sub.add_parser("v3-preview", help="Evalúa un export ficticio de RDS v3 sin conexión ni escritura")
    v3.add_argument("input", type=Path)
    v3.add_argument("-o", "--output", type=Path)
    args = p.parse_args(argv)
    try:
        if args.command == "diff":
            before = json.loads(args.before.read_text(encoding="utf-8"))
            after = json.loads(args.after.read_text(encoding="utf-8"))
            data = compare(before, after)
        else:
            payload = json.loads(args.input.read_text(encoding="utf-8"))
        if args.command == "evaluate":
            policy = Policy.from_mapping(json.loads(args.policy.read_text(encoding="utf-8"))) if args.policy else Policy()
            if isinstance(payload, list):
                data = [evaluate(x, policy) for x in payload]
            else:
                data = evaluate(payload, policy)
        elif args.command == "nvd-match":
            data = evaluate_nvd_configurations(payload["cve"], payload["configurations"], payload["inventory"])
        elif args.command == "v3-preview":
            data = evaluate_v3_export(payload["row"], authorized_tenant=payload["authorized_tenant"],
                                      assessed_at=payload["assessed_at"], verified_context=payload.get("verified_context"))
        elif args.command == "kri":
            data = summarize(payload["evaluations"], payload["assets"], payload["discoveries"],
                             as_of=payload.get("as_of"), inventory_complete=payload.get("inventory_complete", False))
        content = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        if args.output:
            args.output.write_text(content, encoding="utf-8")
        else:
            sys.stdout.write(content)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
