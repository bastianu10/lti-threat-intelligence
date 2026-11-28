"""Motor determinista contextual, sin I/O, red, modelos ni efectos secundarios.

Las escalas y umbrales de Policy son hipótesis académicas calibrables, NO
CVSS Environmental Score ni riesgo cuantitativo financiero. Python >=3.10.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import re
from typing import Any

VERSION = "risk-engine-v1.3.0-aws-rds-unified"
CONFIRM_METHODS = frozenset({
    "verified_nvd_configuration", "verified_vendor_advisory",
    "validated_scanner", "verified_ghsa_package", "manual_verified",
})
FINAL_STATES = frozenset({"confirmed", "candidate", "unknown", "not_applicable", "rejected"})


class ValidationError(ValueError):
    """Input incompatible with the documented contract; never score it silently."""


def _fail(field: str, message: str) -> None:
    raise ValidationError(f"{field}: {message}")


def _obj(value: Any, name: str) -> dict:
    if not isinstance(value, dict):
        _fail(name, "debe ser un objeto JSON")
    return value


def _text(value: Any, name: str, *, nonempty: bool = True) -> str:
    if not isinstance(value, str) or (nonempty and not value.strip()):
        _fail(name, "debe ser una cadena de texto" + (" no vacía" if nonempty else ""))
    return value.strip()


def _bool_or_none(value: Any, name: str) -> bool | None:
    if value is not None and not isinstance(value, bool):
        _fail(name, "usar true, false o null (no cadenas)")
    return value


def _number(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (float, int)) or not math.isfinite(value):
        _fail(name, "debe ser un número finito")
    if not minimum <= value <= maximum:
        _fail(name, f"debe estar entre {minimum} y {maximum}")
    return float(value)


def _integer(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        _fail(name, f"debe ser entero entre {minimum} y {maximum}")
    return value


def _when(value: Any, name: str, required: bool = False, date_only_utc: bool = False) -> datetime | None:
    if value is None:
        if required:
            _fail(name, "fecha requerida, con zona horaria")
        return None
    _text(value, name)
    try:
        if date_only_utc and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        _fail(name, "fecha ISO-8601 inválida")
    if ts.tzinfo is None or ts.utcoffset() is None:
        _fail(name, "debe incluir zona horaria")
    return ts.astimezone(timezone.utc)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


@dataclass(frozen=True)
class Policy:
    version: str = VERSION
    epss_medium: float = 0.01
    epss_high: float = 0.10
    epss_max_age_days: int = 2
    kev_max_age_days: int = 2
    cvss_max_age_days: int = 2
    inventory_max_age_days: int = 90
    exposure_max_age_days: int = 30
    control_max_age_days: int = 30
    max_control_reduction_per_dimension: int = 1
    # No external automations for remediations; KEV is an urgency floor only on confirmed cases.
    kev_priority_floor: int = 1
    # Missing EPSS -> conservative ordinal '2', but always marked for human verification.
    missing_epss_likelihood: int = 2
    # Materia: probabilidad para escenarios de los siguientes 12 meses.
    # EPSS a 30 días solo aporta una señal de tamizaje. No es probabilidad anual.
    formal_horizon_months: int = 12

    @classmethod
    def from_mapping(cls, raw: dict | None) -> "Policy":
        if raw is None:
            return cls()
        data = _obj(raw, "policy")
        extra = set(data) - set(cls.__dataclass_fields__)
        if extra:
            _fail("policy", f"atributos desconocidos: {sorted(extra)}")
        p = cls(**data)
        _text(p.version, "policy.version")
        _number(p.epss_medium, "policy.epss_medium", 0, 1)
        _number(p.epss_high, "policy.epss_high", 0, 1)
        if not p.epss_medium < p.epss_high:
            _fail("policy", "epss_medium debe ser menor que epss_high")
        for name in ("epss_max_age_days", "kev_max_age_days", "cvss_max_age_days", "inventory_max_age_days", "exposure_max_age_days", "control_max_age_days"):
            _integer(getattr(p, name), "policy." + name, 1, 3650)
        _integer(p.max_control_reduction_per_dimension, "policy.max_control_reduction_per_dimension", 0, 2)
        _integer(p.kev_priority_floor, "policy.kev_priority_floor", 1, 4)
        _integer(p.missing_epss_likelihood, "policy.missing_epss_likelihood", 1, 3)
        if p.formal_horizon_months != 12:
            _fail("policy.formal_horizon_months", "la metodología del curso requiere horizonte de 12 meses")
        return p


def _decision(code: str, text: str, evidence: list[str] | None = None) -> dict:
    return {"regla": code, "explicacion": text, "evidencias": sorted(set(evidence or []))}


def _cvss_preferred(records: Any) -> tuple[dict | None, list[dict]]:
    if not isinstance(records, list):
        _fail("vulnerability.cvss", "debe ser lista")
    rank = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}
    checked = []
    for i, r in enumerate(records):
        d = _obj(r, f"vulnerability.cvss[{i}]")
        version = _text(d.get("version"), f"vulnerability.cvss[{i}].version")
        if version not in rank:
            _fail("vulnerability.cvss", f"versión no soportada: {version}")
        score = _number(d.get("score"), f"vulnerability.cvss[{i}].score", 0, 10)
        vector = _text(d.get("vector"), f"vulnerability.cvss[{i}].vector")
        if version in ("3.0", "3.1", "4.0") and not vector.startswith("CVSS:" + version + "/"):
            _fail("vulnerability.cvss", f"vector no corresponde a CVSS {version}")
        checked.append({"version": version, "score": score, "vector": vector,
                        "source": d.get("source", "unspecified")})
    authority = {"nvd": 0, "nvd-primary": 0, "vendor": 1, "ghsa": 2}
    checked.sort(key=lambda r: (rank[r["version"]], authority.get(str(r["source"]).lower(), 3),
                                r["vector"], r["score"]))
    return (checked[0] if checked else None), checked


def _vector_fields(cvss: dict | None) -> dict[str, str]:
    if cvss is None:
        return {}
    result = {}
    for field in cvss["vector"].split("/"):
        if ":" in field:
            k, v = field.split(":", 1)
            result[k.upper()] = v.upper()
    return result


def _impact_from_vector(cvss: dict | None) -> set[str] | None:
    if cvss is None:
        return None
    vals = _vector_fields(cvss)
    keys = ("VC", "VI", "VA") if cvss["version"] == "4.0" else ("C", "I", "A")
    # CVSS v4 affected subsequent system SC/SI/SA are *also* relevant as impact clues.
    present = set()
    # All mandatory impact metrics must be explicitly present to infer 0 impact.
    if not all(key in vals for key in keys):
        return None
    for key, axis in zip(keys, "CIA"):
        if vals.get(key) != "N":
            present.add(axis)
    if cvss["version"] == "4.0":
        subsequent = ("SC", "SI", "SA")
        if not all(key in vals for key in subsequent):
            return None
        for key, axis in zip(subsequent, "CIA"):
            if vals.get(key) != "N":
                present.add(axis)
    return present


def _risk_level(value: int) -> str:
    # Matriz de la presentación 1.2.5 (20a página del PDF):
    # 1 aceptable, 2 bajo, 3-4 medio, 6 alto, 9 inaceptable.
    if value >= 9: return "inaceptable"
    if value >= 6: return "alto"
    if value >= 3: return "medio"
    if value == 2: return "bajo"
    return "aceptable"


def _risk_priority(value: int) -> int:
    return 1 if value >= 9 else 2 if value >= 6 else 3 if value >= 3 else 4


def _control_effects(data: Any, cve: str, comp: str, as_of: datetime,
                     policy: Policy, notes: list[dict], flags: set[str]) -> tuple[int, int, list[str]]:
    if not isinstance(data, list):
        _fail("controls", "debe ser lista")
    eligible: dict[str, list[str]] = {"likelihood": [], "impact": []}
    for i, original in enumerate(data):
        d = _obj(original, f"controls[{i}]")
        cid = _text(d.get("id"), f"controls[{i}].id")
        dimension = d.get("target")
        if dimension not in eligible:
            _fail(f"controls[{i}].target", "debe ser likelihood o impact")
        verified = _bool_or_none(d.get("verified"), f"controls[{i}].verified")
        effective = _bool_or_none(d.get("effective"), f"controls[{i}].effective")
        evidence = d.get("evidence_ref")
        approved = d.get("approved_by")
        checked = _when(d.get("verified_at"), f"controls[{i}].verified_at")
        expires = _when(d.get("expires_at"), f"controls[{i}].expires_at")
        scope_cve = d.get("cve")
        scope_comp = d.get("component_id")
        if scope_cve is not None:
            _text(scope_cve, f"controls[{i}].cve")
        if scope_comp is not None:
            _text(scope_comp, f"controls[{i}].component_id")
        scope_ok = scope_cve == cve and scope_comp == comp
        time_ok = checked is not None and checked <= as_of and as_of - checked <= timedelta(days=policy.control_max_age_days)
        if expires is not None:
            time_ok = time_ok and as_of <= expires
        # Curso 1.2.5.1: diseño e implementación por un lado, eficacia operativa
        # observada en el periodo por otro. Una mera casilla no acredita un control.
        design = _bool_or_none(d.get("design_effective"), f"controls[{i}].design_effective")
        operation = _bool_or_none(d.get("operating_effective"), f"controls[{i}].operating_effective")
        coverage = _bool_or_none(d.get("coverage_verified"), f"controls[{i}].coverage_verified")
        design_ref = d.get("design_evidence_ref")
        operational_ref = d.get("operational_evidence_ref")
        effect_basis = d.get("effect_justification")
        for field, value in (("design_evidence_ref", design_ref),
                             ("operational_evidence_ref", operational_ref),
                             ("effect_justification", effect_basis)):
            if value is not None:
                _text(value, f"controls[{i}].{field}")
        accepted = (verified is True and effective is True and design is True and
                    operation is True and coverage is True and
                    isinstance(evidence, str) and bool(evidence.strip()) and
                    isinstance(design_ref, str) and bool(design_ref.strip()) and
                    isinstance(operational_ref, str) and bool(operational_ref.strip()) and
                    isinstance(effect_basis, str) and bool(effect_basis.strip()) and
                    isinstance(approved, str) and bool(approved.strip()) and
                    scope_ok and time_ok)
        if accepted:
            eligible[dimension].append(cid)
            notes.append(_decision("CONTROL_VERIFICADO", f"Control {cid} con diseño, cobertura y operación documentados para {comp}/{cve}; objetivo {dimension}. Reducción ordinal sujeta a política.", [evidence, design_ref, operational_ref]))
        else:
            flags.add("CONTROL_NO_ACREDITADO")
            notes.append(_decision("CONTROL_DESCARTADO", f"Control {cid} no reduce riesgo: falta acreditar diseño, operación, cobertura, causalidad, aprobación, alcance, vigencia o evidencia."))
    prob_red = min(len(eligible["likelihood"]), policy.max_control_reduction_per_dimension)
    impact_red = min(len(eligible["impact"]), policy.max_control_reduction_per_dimension)
    return prob_red, impact_red, sorted(eligible["likelihood"] + eligible["impact"])


def evaluate(record: dict, policy: Policy | None = None) -> dict:
    """Pure, immutable-context evaluation. Does not talk to DB, Bedrock, AWS or Slack."""
    d = _obj(record, "entrada")
    p = Policy.from_mapping(asdict(policy)) if policy is not None else Policy()
    assessed_at = _when(d.get("assessed_at"), "assessed_at", required=True)
    assert assessed_at is not None
    case = _text(d.get("case_id"), "case_id")
    cve = _text(d.get("cve"), "cve").upper()
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
        _fail("cve", "identificador CVE inválido")
    component_id = _text(d.get("component_id"), "component_id")
    tenant_id = _text(d.get("tenant_id"), "tenant_id")
    app = _obj(d.get("applicability"), "applicability")
    state = _text(app.get("state"), "applicability.state")
    if state not in FINAL_STATES:
        _fail("applicability.state", "valor no reconocido")
    method = app.get("method")
    if method is not None:
        _text(method, "applicability.method")
    evidence = app.get("evidence_refs", [])
    if not isinstance(evidence, list) or any(not isinstance(x, str) or not x.strip() for x in evidence):
        _fail("applicability.evidence_refs", "debe ser lista de identificadores no vacíos")
    if state in ("confirmed", "not_applicable", "rejected") and (method not in CONFIRM_METHODS or not evidence):
        # Fail safe: never elevate an unsupported claim to confirmed.
        state = "candidate" if state == "confirmed" else "unknown"
        forced_candidate = True
    else:
        forced_candidate = False
    asset = _obj(d.get("asset"), "asset")
    crit = _integer(asset.get("criticality"), "asset.criticality", 1, 5)
    if asset.get("code") is not None:
        _text(asset.get("code"), "asset.code")
    exposure = _bool_or_none(asset.get("exposed_internet"), "asset.exposed_internet")
    environment = _text(asset.get("environment"), "asset.environment")
    deployment = asset.get("deployment_state", "unknown")
    if deployment not in ("operational", "proposed", "unknown"):
        _fail("asset.deployment_state", "operational, proposed o unknown")
    inv_state = asset.get("inventory_state", "unknown")
    if inv_state not in ("reconciled", "discrepancy", "unknown"):
        _fail("asset.inventory_state", "reconciled, discrepancy o unknown")
    inv_at = _when(asset.get("verified_at"), "asset.verified_at")
    business_impacts = asset.get("business_impacts")
    if business_impacts is not None:
        business_impacts = _obj(business_impacts, "asset.business_impacts")
        if set(business_impacts) != set("CIA"):
            _fail("asset.business_impacts", "debe contener exactamente C, I y A")
        business_impacts = {key: _integer(business_impacts[key], "asset.business_impacts." + key, 1, 3)
                            for key in "CIA"}
    vuln = _obj(d.get("vulnerability"), "vulnerability")
    vuln_status = _text(vuln.get("status"), "vulnerability.status").lower()
    selected, cvss_all = _cvss_preferred(vuln.get("cvss", []))
    cvss_at = _when(vuln.get("cvss_checked_at"), "vulnerability.cvss_checked_at")
    kev = _obj(vuln.get("kev", {}), "vulnerability.kev")
    listed = _bool_or_none(kev.get("listed"), "vulnerability.kev.listed")
    kev_at = _when(kev.get("checked_at"), "vulnerability.kev.checked_at")
    epss = vuln.get("epss")
    epss_score, epss_at = None, None
    if epss is not None:
        epss = _obj(epss, "vulnerability.epss")
        epss_score = _number(epss.get("score"), "vulnerability.epss.score", 0, 1)
        epss_at = _when(epss.get("date"), "vulnerability.epss.date", required=True, date_only_utc=True)
    # Valoración formal separada del tamizaje técnico. El responsable de riesgo
    # certifica la probabilidad contextual para el horizonte definido en clase.
    scenario = d.get("risk_scenario")
    approved_p = None
    scenario_ref = None
    if scenario is not None:
        scenario = _obj(scenario, "risk_scenario")
        scenario_ref = _text(scenario.get("event"), "risk_scenario.event")
        _text(scenario.get("threat"), "risk_scenario.threat")
        _text(scenario.get("consequence"), "risk_scenario.consequence")
        if scenario.get("horizon_months") != p.formal_horizon_months:
            _fail("risk_scenario.horizon_months", "debe corresponder al horizonte de 12 meses del curso")
        rating = scenario.get("likelihood_12m")
        if rating is not None:
            rating = _integer(rating, "risk_scenario.likelihood_12m", 1, 3)
            assessor = scenario.get("assessed_by")
            owner_approval = scenario.get("approved_by")
            refs = scenario.get("evidence_refs", [])
            date = _when(scenario.get("approved_at"), "risk_scenario.approved_at")
            if (isinstance(assessor, str) and assessor.strip() and
                isinstance(owner_approval, str) and owner_approval.strip() and
                isinstance(refs, list) and bool(refs) and
                all(isinstance(x, str) and x.strip() for x in refs) and
                date is not None and date <= assessed_at):
                approved_p = rating
    governance = d.get("governance")
    approved_tolerance = None
    risk_owner = None
    if governance is not None:
        governance = _obj(governance, "governance")
        risk_owner = governance.get("risk_owner")
        if risk_owner is not None:
            risk_owner = _text(risk_owner, "governance.risk_owner")
        if governance.get("tolerance_max_score") is not None:
            tol = _integer(governance["tolerance_max_score"], "governance.tolerance_max_score", 1, 9)
            if tol not in (1, 2, 3, 4, 6, 9):
                _fail("governance.tolerance_max_score", "no pertenece a la matriz 3x3")
            if (risk_owner and isinstance(governance.get("policy_ref"), str) and
                governance["policy_ref"].strip() and
                isinstance(governance.get("approved_by"), str) and
                governance["approved_by"].strip() and
                isinstance(governance.get("evidence_ref"), str) and
                governance["evidence_ref"].strip() and
                (_when(governance.get("approved_at"), "governance.approved_at") is not None and
                 _when(governance.get("approved_at"), "governance.approved_at") <= assessed_at)):
                approved_tolerance = tol
    controls = d.get("controls", [])
    # Validate audit/source info but do not dump private records into the returned summary.
    source = _obj(d.get("source", {}), "source")
    # No se aceptan datos privados arbitrarios dentro de la procedencia.
    allowed_source = {"snapshot", "manifest_sha256", "inventory_revision", "record_ref", "cmdb_revision"}
    extra_source = set(source) - allowed_source
    if extra_source:
        _fail("source", f"campos no permitidos: {sorted(extra_source)}")
    for key, value in source.items():
        _text(value, f"source.{key}")
    notes: list[dict] = []
    flags: set[str] = set()
    input_sha = hashlib.sha256(_canonical(d)).hexdigest()
    if forced_candidate:
        flags.add("APLICABILIDAD_SIN_EVIDENCIA")
        notes.append(_decision("EVIDENCIA_INSUFICIENTE", "Un estado concluyente carece de método y evidencias suficientes; se degradó a evaluación no concluyente."))
    if deployment == "proposed":
        flags.add("ACTIVO_PROPUESTO")
    elif deployment == "unknown":
        flags.add("ESTADO_DESPLIEGUE_DESCONOCIDO")
    if inv_state != "reconciled":
        flags.add("INVENTARIO_DISCREPANTE" if inv_state == "discrepancy" else "INVENTARIO_SIN_CONCILIAR")
    if inv_at is None or inv_at > assessed_at or assessed_at - inv_at > timedelta(days=p.inventory_max_age_days):
        flags.add("INVENTARIO_NO_VIGENTE")
    if exposure is None:
        flags.add("EXPOSICION_DESCONOCIDA")
    elif not (isinstance(asset.get("exposure_evidence_ref"), str) and
              asset["exposure_evidence_ref"].strip() and
              (_when(asset.get("exposure_verified_at"), "asset.exposure_verified_at") is not None and
               _when(asset.get("exposure_verified_at"), "asset.exposure_verified_at") <= assessed_at and
               assessed_at - _when(asset.get("exposure_verified_at"), "asset.exposure_verified_at") <= timedelta(days=p.exposure_max_age_days))):
        flags.add("EXPOSICION_SIN_EVIDENCIA")
    if listed is None or kev_at is None or kev_at > assessed_at or assessed_at - kev_at > timedelta(days=p.kev_max_age_days):
        flags.add("KEV_NO_VERIFICADO")
    if cvss_at is None or cvss_at > assessed_at or assessed_at - cvss_at > timedelta(days=p.cvss_max_age_days):
        flags.add("CVSS_NO_VERIFICADO_DIARIAMENTE")
    if epss_score is None or epss_at is None or epss_at > assessed_at or assessed_at - epss_at > timedelta(days=p.epss_max_age_days):
        flags.add("EPSS_AUSENTE_O_CADUCADO")
    if selected is None:
        flags.add("CVSS_AUSENTE")
    if selected is not None and any(r["version"] == selected["version"] and
                                     (r["vector"] != selected["vector"] or r["score"] != selected["score"])
                                     for r in cvss_all):
        flags.add("CVSS_FUENTES_DIFIEREN")
        notes.append(_decision("DIVERGENCIA_CVSS", "Se eligió la fuente preferida, pero hay métricas divergentes de la misma versión; revisar."))
    if vuln_status not in ("analyzed", "modified", "rejected", "reject", "withdrawn"):
        flags.add("ESTADO_NVD_NO_VALIDADO")
    if approved_p is None:
        flags.add("PROBABILIDAD_ANUAL_SIN_APROBACION")
        notes.append(_decision("HORIZONTE_DISTINTO_EPSS", "Probabilidad P×I del curso: horizonte 12 meses; EPSS solo es señal de explotación poblacional a 30 días. El cálculo sin probabilidad anual aprobada es tamizaje provisional."))
    else:
        notes.append(_decision("PROBABILIDAD_ANUAL_APROBADA", f"Valoración ordinal de probabilidad a {p.formal_horizon_months} meses: {approved_p}/3, con evidencias y aprobación de responsable."))
    if approved_tolerance is None:
        flags.add("TOLERANCIA_NO_APROBADA")
    if business_impacts is None:
        flags.add("IMPACTO_CIA_NO_ESPECIFICADO")
    elif not (isinstance(asset.get("business_impacts_approved_by"), str) and
              asset["business_impacts_approved_by"].strip() and
              isinstance(asset.get("business_impacts_evidence_ref"), str) and
              asset["business_impacts_evidence_ref"].strip()):
        flags.add("IMPACTO_CIA_NO_APROBADO")
    notes.append(_decision("APLICABILIDAD", f"Estado de aplicabilidad: {state} (método: {method or 'no determinado'}).", evidence))
    if state == "rejected" and vuln_status not in ("rejected", "reject", "withdrawn"):
        state = "unknown"
        flags.add("RECHAZO_INCONSISTENTE")
        notes.append(_decision("RECHAZO_SIN_FUENTE", "Se afirma CVE rechazada, pero el registro de vulnerabilidad no tiene ese estado: requiere comprobar fuente."))
    if vuln_status in ("rejected", "reject", "withdrawn"):
        state = "rejected"
        notes.append(_decision("CVE_INVALIDADA", "La fuente marca el registro como rechazado o retirado; no se evalúa riesgo activo."))
    if state in ("rejected", "not_applicable"):
        return _result(d, p, input_sha, state, "excluded", None, None,
                       None, selected, cvss_all, flags, notes, [], assessed_at, [])
    if deployment == "proposed":
        notes.append(_decision("ACTIVO_NO_OPERATIVO", "Activo identificado como propuesta: no se declara riesgo operativo actual."))
        return _result(d, p, input_sha, state, "planned_asset", None, None,
                       None, selected, cvss_all, flags, notes, [], assessed_at, [])
    if state != "confirmed":
        # A threat may be urgent to VERIFY without evidence of actual applicability.
        if listed is True and exposure is True:
            verification_priority = "P1"
        elif listed is True or (selected and selected["score"] >= 9 and exposure is True):
            verification_priority = "P2"
        else:
            verification_priority = "P3"
        notes.append(_decision("VERIFICACION_PREVIA", "No se calcula riesgo confirmado sin demostrar aplicabilidad. La prioridad indicada es de investigación, no de remediación."))
        return _result(d, p, input_sha, state, "verification_required", None, None,
                       verification_priority, selected, cvss_all,
                       flags, notes, [], assessed_at, [])
    # Confirmed: ordinal likelihood inferred from signals; never interpret as a numeric probability.
    valid_epss = (epss_score is not None and epss_at is not None and epss_at <= assessed_at and
                  assessed_at - epss_at <= timedelta(days=p.epss_max_age_days))
    if listed is True:
        likelihood = 3
        notes.append(_decision("KEV_CONFIRMADO", "La CVE figura en KEV: hay evidencia de explotación conocida; se aplica urgencia de tratamiento."))
    elif valid_epss:
        likelihood = 3 if epss_score >= p.epss_high else 2 if epss_score >= p.epss_medium else 1
        notes.append(_decision("EPSS_BANDA", f"EPSS {epss_score:.6f} se interpreta como banda ordinal de tamizaje {likelihood} según política de prueba; no es riesgo empresarial ni probabilidad de ESTE activo."))
    else:
        likelihood = p.missing_epss_likelihood
        notes.append(_decision("EPSS_SIN_DATO", f"EPSS inexistente/caducado: banda provisional {likelihood}, requiere revisión."))
    av_network = _vector_fields(selected).get("AV") == "N"
    if av_network and exposure is True and listed is not True:
        likelihood = min(3, likelihood + 1)
        notes.append(_decision("EXPOSICION_VERIFICAR", "CVSS indica vector de red y el inventario declara exposición pública; se eleva una banda de tamizaje (no la probabilidad anual aprobada)."))
    elif exposure is True and not av_network:
        notes.append(_decision("EXPOSICION_NO_EQUIVALE_A_EXPLOTABILIDAD", "La exposición pública no aumenta por sí sola la probabilidad si el vector de ataque no es de red o es desconocido."))
    screening_likelihood = likelihood
    if approved_p is not None:
        # La probabilidad aprobada debe haber tenido en cuenta exposición real;
        # no se le suma un punto de nuevo ni se transforma EPSS en prob. anual.
        likelihood = approved_p
        notes.append(_decision("PROBABILIDAD_FORMAL", "Para P×I se usa la valoración anual aprobada, no la banda EPSS de tamizaje."))
    base_impact = 1 if crit <= 2 else 2 if crit <= 4 else 3
    affected = _impact_from_vector(selected)
    if business_impacts is None:
        # Contextual, explicitly preliminary heuristic; overrides require owner approval.
        business_impacts = {k: base_impact for k in "CIA"}
        classification = str(asset.get("information_classification") or "").strip().lower()
        if classification in ("restringida", "restricted", "secreta", "secret"):
            business_impacts["C"] = max(business_impacts["C"], 3)
        elif classification in ("confidencial", "confidential"):
            business_impacts["C"] = max(business_impacts["C"], 2)
        for metric, axis in (("rto_minutes", "A"), ("rpo_minutes", "I")):
            value = asset.get(metric)
            if value is not None:
                value = _integer(value, "asset." + metric, 0, 525600)
                if value <= (30 if metric == "rto_minutes" else 5):
                    business_impacts[axis] = max(business_impacts[axis], 3)
                elif value <= (240 if metric == "rto_minutes" else 60):
                    business_impacts[axis] = max(business_impacts[axis], 2)
        notes.append(_decision("IMPACTO_PROVISIONAL",
            f"Impacto C/I/A estimado desde criticidad {crit}/5, clasificación y objetivos RTO/RPO disponibles: {business_impacts}. Requiere validación del dueño."))
    if affected is None:
        impact = max(business_impacts.values())
        notes.append(_decision("CVSS_SIN_IMPACTOS", "Se emplea máximo impacto empresarial por faltar dimensiones C/I/A verificables en el vector."))
    elif not affected:
        impact = 1
        flags.add("VECTOR_SIN_IMPACTO_CIA")
        notes.append(_decision("IMPACTO_CIA_CERO", "El vector declara C/I/A sin impacto; se asigna banda mínima provisional y requiere comprobar coherencia de CVSS."))
    else:
        impact = max(business_impacts[k] for k in affected)
        notes.append(_decision("IMPACTO_CIA", f"Impacto {impact} según dimensiones técnicas afectadas {','.join(sorted(affected))} y valoración del activo."))
    inherent = likelihood * impact
    red_l, red_i, used_controls = _control_effects(controls, cve, component_id, assessed_at, p, notes, flags)
    residual_l = max(1, likelihood - red_l)
    residual_i = max(1, impact - red_i)
    residual = residual_l * residual_i
    priority_rank = _risk_priority(residual)
    notes.append(_decision("MATRIZ_3X3", f"Riesgo inherente {likelihood}×{impact}={inherent}; residual {residual_l}×{residual_i}={residual}. Escalas ordinales, no probabilidad financiera."))
    if listed is True:
        priority_rank = min(priority_rank, p.kev_priority_floor)
        notes.append(_decision("PISO_KEV", f"Piso operativo P{p.kev_priority_floor} por explotación conocida, separado del riesgo residual."))
    elif selected is not None and selected["score"] >= 9 and exposure is True:
        priority_rank = min(priority_rank, 2)
        notes.append(_decision("PISO_CVSS_PUBLICO", "Se exige al menos P2 por CVSS >=9 y exposición pública declarada."))
    if epss_score is not None and valid_epss and epss_score >= p.epss_high and exposure is True:
        priority_rank = min(priority_rank, 2)
        notes.append(_decision("PISO_EPSS_PUBLICO", "Se exige al menos P2 por EPSS alto y exposición pública."))
    outcome = "assessed" if not flags else "provisional_assessment"
    notes.append(_decision("PRIORIDAD", f"Prioridad operativa P{priority_rank}, distinta de severidad CVSS y de riesgo residual."))
    if approved_tolerance is not None:
        notes.append(_decision("TOLERANCIA_RIESGO", f"Riesgo residual {residual}/9 {'supera' if residual > approved_tolerance else 'no supera'} el límite aprobado {approved_tolerance}/9; la aceptación nunca es automática."))
    result = _result(d, p, input_sha, state, outcome,
                   {"likelihood": likelihood, "impact": impact, "score": inherent, "level": _risk_level(inherent)},
                   {"likelihood": residual_l, "impact": residual_i, "score": residual, "level": _risk_level(residual)},
                   f"P{priority_rank}", selected, cvss_all, flags, notes,
                   used_controls, assessed_at, sorted(affected or []))
    result["metodologia"] = "matriz_ordinal_3x3_12m" if approved_p is not None else "tamizaje_provisional_no_probabilidad_anual"
    result["riesgo_propietario"] = risk_owner
    result["tolerancia_aprobada"] = approved_tolerance
    result["supera_tolerancia"] = residual > approved_tolerance if approved_tolerance is not None else None
    result["requiere_plan_tratamiento"] = (residual > approved_tolerance if approved_tolerance is not None else None)
    result["aceptacion_automatica"] = False
    result["probabilidad_tamizaje"] = screening_likelihood
    result["probabilidad_anual_aprobada"] = approved_p
    result["escenario"] = scenario_ref
    result["tratamientos_a_considerar"] = ["mitigar", "evitar", "transferir", "aceptar_con_autorizacion"]
    # Recalcular hash después de todas las extensiones; SHA es integridad lógica, no firma.
    result.pop("evaluacion_sha256")
    result["evaluacion_sha256"] = hashlib.sha256(_canonical(result)).hexdigest()
    return result


def _result(data: dict, policy: Policy, digest: str, applicability: str, status: str,
            inherent: dict | None, residual: dict | None,
            priority: str | None, selected: dict | None,
            all_cvss: list, flags: set, notes: list, controls_used: list,
            when: datetime, affected: list) -> dict:
    # Digest of input and policy makes repeated evaluations checkable.
    pdigest = hashlib.sha256(_canonical(asdict(policy))).hexdigest()
    result = {
        "motor": policy.version, "politica_sha256": pdigest,
        "entrada_sha256": digest, "case_id": data["case_id"],
        "tenant_id": data["tenant_id"], "component_id": data["component_id"],
        "asset_code": data.get("asset", {}).get("code"),
        "cve": data["cve"].upper(), "evaluado_en": when.isoformat(),
        "estado_aplicabilidad": applicability, "estado_evaluacion": status,
        "severidad_tecnica": selected, "metricas_cvss_disponibles": all_cvss,
        "riesgo_inherente": inherent, "riesgo_residual": residual,
        "prioridad_operativa": priority,
        "prioridad_tipo": "investigacion" if status == "verification_required" else "tratamiento" if priority else None,
        "controles_descontados": controls_used, "dimensiones_cia_afectadas": affected,
        "advertencias": sorted(flags), "razones": notes,
        "fuente": data.get("source", {}),
        "requiere_revision_humana": status != "excluded" and (bool(flags) or status != "assessed" or priority in ("P1", "P2")),
        "accion_automatica_autorizada": False,
    }
    result["evaluacion_sha256"] = hashlib.sha256(_canonical(result)).hexdigest()
    return result
