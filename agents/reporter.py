"""Rapports déterministes construits à partir des preuves du corrélateur."""

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Protocol

from agents.correlator import event_time
from orchestration.incidents import Incident


class ReviewNotesProvider(Protocol):
    """Extension facultative pour suggérer des vérifications, sans modifier les preuves."""

    def suggest_checks(self, incident: Incident) -> tuple[str, ...]: ...


@dataclass(frozen=True)
class ReportEntry:
    payload: dict
    markdown: str


def date_text(value, precision=None):
    if value is None:
        return None
    if precision == "minute":
        return value.isoformat(timespec="minutes")
    if precision == "second":
        return value.isoformat(timespec="seconds")
    if precision and precision.startswith("fractional_second_"):
        digits = min(6, int(precision.rsplit("_", 1)[1]))
        text = value.isoformat(timespec="microseconds")
        prefix, suffix = text.split(".", 1)
        return f"{prefix}.{suffix[:digits]}{suffix[6:]}"
    return value.isoformat()


def json_value(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [json_value(item) for item in value]
    return value


def verification_checks(incident):
    checks = ["Relire les lignes source associées et confirmer les entités réseau."]
    if incident.temporal_match != "certain_within_window" or incident.timestamp_precision in {"minute", "mixed"}:
        checks.append("Vérifier la précision des horodatages et la synchronisation des horloges.")
    if incident.suricata_signatures:
        checks.append("Vérifier le contexte de déclenchement et la pertinence de la signature Suricata.")
    if incident.models:
        checks.append("Examiner les scores et seuils par modèle ainsi que les éventuels désaccords.")
    return checks


def inline(value):
    """Empêcher un champ de journal de créer du balisage ou une nouvelle ligne."""
    if value is None:
        return "indisponible"
    if isinstance(value, (list, tuple)):
        return ", ".join(inline(item) for item in value) if value else "aucun"
    text = " ".join(str(value).splitlines())
    return "".join(f"&#{ord(char)};" if char in "&<>`|*_[\\]!" else char for char in text)


def render_report(incident: Incident, notes: ReviewNotesProvider | None = None) -> ReportEntry:
    payload = json_value(asdict(incident))
    # Les bornes du rapport sont les heures observées, avec leur résolution de source.
    observed = sorted((time for item in incident.evidence
                       if item.signals and (time := event_time(item.event))),
                      key=lambda time: time.first)
    for key, time in zip(("timestamp_start", "timestamp_end"), (observed[0], observed[-1]) if observed else (None, None)):
        payload[key] = date_text(time.observed, time.precision) if time else None
    for data, item in zip(payload["evidence"], incident.evidence, strict=True):
        event = item.event
        data["event"]["timestamp_start"] = date_text(event.timestamp_start, event.timestamp_precision)
        data["event"]["observed_at"] = date_text(event.observed_at, event.observed_at_precision)
    payload["summary"] = (
        f"Suspicion à vérifier dans la capture {incident.capture_id}. "
        f"Signaux à examiner · {incident.alert_count}. Événements associés · {len(incident.event_ids)}."
    )
    payload["verification_checks"] = verification_checks(incident)
    if notes is not None:
        payload["unverified_suggested_checks"] = list(notes.suggest_checks(incident))

    lines = [
        f"## Incident {incident.incident_id}", "", inline(payload["summary"]), "",
        f"- Statut · à vérifier ({inline(incident.validation_status)})",
        f"- Priorité · {incident.priority} ({inline(incident.priority_reasons)})",
        f"- Période observée · {inline(payload['timestamp_start'])} → {inline(payload['timestamp_end'])}",
        f"- Horloge et précision · {inline(incident.clock_domain)}, {inline(incident.timestamp_precision)}",
        f"- Entités de la première preuve · {inline(incident.source_ip)} → {inline(incident.destination_ip)}",
        f"- Protocoles et ports · {inline(incident.protocols)}, aller {inline(incident.source_ports)}, retour {inline(incident.destination_ports)}",
        f"- Sources et modèles · {inline(incident.sensors)}, {inline(incident.models)}",
        f"- Signatures Suricata · {inline(incident.suricata_signatures)}",
        f"- Raisons du regroupement · {inline(incident.grouping_reasons)}",
        f"- Concordance temporelle · {inline(incident.temporal_match)}",
        f"- Clôture · {inline(incident.closure_reason)}",
        f"- Limites et qualité · {inline(incident.limitations)}, {inline(incident.data_quality)}",
        "", "### Preuves", "",
    ]
    for item, data in zip(incident.evidence, payload["evidence"], strict=True):
        event = item.event
        provenance = event.provenance
        lines.extend([
            f"- Événement {inline(event.event_id)} · {inline(event.sensor)} / {inline(event.event_type)}",
            f"  - Provenance · {inline(provenance.path)}, ligne {provenance.line}, ID natif {inline(provenance.native_id)}",
            f"  - Horaire · {inline(data['event']['observed_at'] or data['event']['timestamp_start'])}",
            f"  - Entités · {inline(event.source_ip)} port {inline(event.source_port)} → {inline(event.destination_ip)} port {inline(event.destination_port)}",
            f"  - Signaux · {inline([signal.origin + ' ' + signal.signal_id for signal in item.signals])}",
        ])
        if event.signature:
            lines.append(f"  - Signature · {inline(event.signature)} (gravité native {inline(event.severity)})")
        for signal in item.signals:
            if signal.observation:
                lines.append(f"  - Observation comportementale · {inline(signal.observation)}")
        for score in item.predictions:
            lines.append(
                f"  - {inline(score.model)} · {inline(score.score_name)} = {score.score:.8g}, "
                f"seuil {score.threshold:.8g}, décision {score.decision}"
            )
        if item.abstention:
            lines.append(f"  - Abstention ML · {inline(item.abstention.status)}, {inline(item.abstention.reason)}")
    lines.extend(["", "### Recommandations de vérification", ""])
    lines.extend(f"- {inline(check)}" for check in payload["verification_checks"])
    if payload.get("unverified_suggested_checks"):
        lines.extend(["", "### Suggestions externes à vérifier", ""])
        lines.extend(f"- {inline(check)}" for check in payload["unverified_suggested_checks"])
    return ReportEntry(payload, "\n".join(lines) + "\n")


def build_soc_report(state: dict) -> dict:
    incidents = state.get("incidents", ())
    if not incidents:
        return {"report": None}
    lookup = state.get("observation_lookup")
    if lookup is not None:
        incidents = [lookup.enrich(incident) for incident in incidents]
        return {"incidents": incidents, "report": [
            render_report(incident, state.get("review_notes_provider")) for incident in incidents
        ]}
    return {"report": [render_report(incident, state.get("review_notes_provider"))
                       for incident in incidents]}
