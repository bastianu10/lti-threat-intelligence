"""Conservative three-valued NVD CPE expression matcher.

Consumes ORIGINAL NVD configurations, NOT flattened curada-v3 rangos.
Unknown is never treated as non-vulnerable. Does not claim exhaustive CPE
support; unsupported wildcard escaping/version schemes remain indeterminate.
"""
from __future__ import annotations

import re
from typing import Any
from .core import ValidationError

TRUE, FALSE, UNKNOWN = "true", "false", "unknown"


def _merge(values: list[str], operator: str) -> str:
    if not values:
        return UNKNOWN
    if operator == "AND":
        return FALSE if FALSE in values else UNKNOWN if UNKNOWN in values else TRUE
    if operator == "OR":
        return TRUE if TRUE in values else UNKNOWN if UNKNOWN in values else FALSE
    return UNKNOWN


def _split_cpe(s: str) -> list[str] | None:
    if not isinstance(s, str):
        return None
    parts = re.split(r"(?<!\\):", s)
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        return None
    # Avoid silently decoding CPE escaped wildcards that have special semantics.
    if any("\\" in part or "?" in part for part in parts):
        return None
    return parts


def _ver_tuple(v: str) -> tuple[int, ...] | None:
    if isinstance(v, str) and re.fullmatch(r"\d+(?:\.\d+)*", v.strip()):
        return tuple(map(int, v.strip().split(".")))
    return None


def _version_compare(a: str, b: str, scheme: str) -> int | None:
    # No unjustified strip of qualifiers: 2.0-rc1 is not 2.0.
    if scheme not in ("numeric", "numeric_strict"):
        return None
    aa, bb = _ver_tuple(a), _ver_tuple(b)
    if aa is None or bb is None:
        return None
    size = max(len(aa), len(bb))
    aa, bb = aa + (0,) * (size - len(aa)), bb + (0,) * (size - len(bb))
    return (aa > bb) - (aa < bb)


def _same_label(pattern: str, actual: Any) -> bool | None:
    if pattern == "*":
        return True
    if pattern == "-":
        return None  # literal NA does not mean every possible identity
    if not isinstance(actual, str) or not actual.strip():
        return None
    return pattern.casefold() == actual.casefold()


def _component_match(match: dict, component: dict) -> str:
    parts = _split_cpe(match.get("criteria", ""))
    if not parts:
        return UNKNOWN
    same = [_same_label(parts[i], component.get(field))
            for i, field in ((2, "part"), (3, "vendor"), (4, "product"))]
    if False in same:
        return FALSE
    if None in same:
        return UNKNOWN
    # Other fixed CPE 2.3 fields (update, edition, targetSW, etc.) require
    # inventories with that exact evidence. Mark indeterminate if specified.
    if any(v not in ("*",) for v in parts[6:]):
        return UNKNOWN
    expected = parts[5]
    lower_inc = match.get("versionStartIncluding")
    lower_exc = match.get("versionStartExcluding")
    upper_inc = match.get("versionEndIncluding")
    upper_exc = match.get("versionEndExcluding")
    if lower_inc and lower_exc or upper_inc and upper_exc:
        return UNKNOWN
    version = component.get("version")
    if expected in ("*", "-") and not any((lower_inc, lower_exc, upper_inc, upper_exc)):
        # Product wide, version-independent condition; no forced exact version.
        return TRUE if expected == "*" else UNKNOWN
    if not isinstance(version, str) or not version.strip():
        return UNKNOWN
    if component.get("version_precision") != "exact":
        return UNKNOWN
    scheme = component.get("version_scheme", "unknown")
    if expected not in ("*", "-"):
        r = _version_compare(version, expected, scheme)
        return TRUE if r == 0 else FALSE if r is not None else UNKNOWN
    for bound, inclusive, is_lower in ((lower_inc, True, True), (lower_exc, False, True),
                                        (upper_inc, True, False), (upper_exc, False, False)):
        if bound is None:
            continue
        r = _version_compare(version, bound, scheme)
        if r is None:
            return UNKNOWN
        if is_lower and (r < 0 or (r == 0 and not inclusive)):
            return FALSE
        if not is_lower and (r > 0 or (r == 0 and not inclusive)):
            return FALSE
    return TRUE


def _eval_match(m: dict, components: list[dict], complete: bool,
                findings: list[dict]) -> str:
    states = [_component_match(m, c) for c in components]
    # All component observations are alternatives; positive one suffices.
    value = _merge(states, "OR") if states else UNKNOWN
    if value == UNKNOWN and not states and complete:
        value = FALSE
    if value == FALSE and not complete:
        value = UNKNOWN
    findings.append({"criteria": m.get("criteria"), "vulnerable": m.get("vulnerable"),
                     "resultado": value})
    return value


def _eval_node(node: dict, components: list[dict], complete: bool,
               findings: list[dict]) -> str:
    if not isinstance(node, dict):
        return UNKNOWN
    op = node.get("operator", "OR")
    if op not in ("AND", "OR"):
        return UNKNOWN
    subs = [_eval_match(x, components, complete, findings) for x in node.get("cpeMatch", [])]
    subs += [_eval_node(x, components, complete, findings) for x in node.get("children", [])]
    result = _merge(subs, op)
    if node.get("negate") is True:
        result = {TRUE: FALSE, FALSE: TRUE, UNKNOWN: UNKNOWN}[result]
    return result


def evaluate_nvd_configurations(cve: str, configurations: Any, inventory: dict) -> dict:
    """Return usable applicability input for core.evaluate, or conservative uncertainty.

    inventory.complete=true means fully inventoried products, OS and dependencies
    in the scope. It MUST NEVER be inferred from an arbitrary CSV or scan.
    """
    if not isinstance(inventory, dict) or not isinstance(inventory.get("components"), list):
        raise ValidationError("inventario: se requiere objeto con components[]")
    if type(inventory.get("complete")) is not bool:
        raise ValidationError("inventario.complete debe ser bool explícito")
    if not isinstance(configurations, list):
        raise ValidationError("configurations debe ser lista NVD")
    components, complete = inventory["components"], inventory["complete"]
    for i, item in enumerate(components):
        if not isinstance(item, dict):
            raise ValidationError(f"inventario.components[{i}] inválido")
    detail = []
    config_states = []
    vulnerable_entries = []
    for ix, config in enumerate(configurations):
        if not isinstance(config, dict):
            continue
        nodes = config.get("nodes", [])
        if not isinstance(nodes, list):
            nodes = []
        start = len(detail)
        states = [_eval_node(n, components, complete, detail) for n in nodes]
        config_conditions = detail[start:]
        vuln_here = [x for x in config_conditions if x["vulnerable"] is True]
        vulnerable_entries.extend(vuln_here)
        outcome = _merge(states, "OR")
        # A TRUE branch involving only vulnerable=false platform constraints
        # must NOT establish a vulnerability. A vulnerable product must match.
        if outcome == TRUE and not any(x["resultado"] == TRUE for x in vuln_here):
            outcome = UNKNOWN
        if not vuln_here:
            outcome = UNKNOWN
        config_states.append(outcome)
    result = _merge(config_states, "OR")
    if not configurations or not vulnerable_entries:
        result = UNKNOWN
    if result == TRUE:
        return {"state": "confirmed", "method": "verified_nvd_configuration",
                "evidence_refs": [f"nvd_raw:{cve}:configurations"], "matcher_result": result,
                "conditions": detail}
    if result == FALSE and complete:
        return {"state": "not_applicable", "method": "verified_nvd_configuration",
                "evidence_refs": [f"nvd_raw:{cve}:configurations"], "matcher_result": result,
                "conditions": detail}
    return {"state": "candidate" if any(x["resultado"] == UNKNOWN for x in vulnerable_entries) else "unknown",
            "method": "nvd_configuration_incomplete", "evidence_refs": [f"nvd_raw:{cve}:configurations"],
            "matcher_result": UNKNOWN, "conditions": detail}
