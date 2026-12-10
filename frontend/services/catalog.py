"""Catalogue des analyses et des documents SOC accessibles au frontend."""

from dataclasses import dataclass
from pathlib import Path
import json
import re

from config import PROJECT_ROOT

OUTPUT = PROJECT_ROOT / "reports/output"
DEMO = PROJECT_ROOT / "reports/demo"
RUNS = OUTPUT / "sentinel"
MODELS = PROJECT_ROOT / "models/jour3"


@dataclass(frozen=True)
class Analysis:
    id: str
    label: str
    metrics: Path
    report: Path
    replay: Path | None = None
    archive: Path | None = None
    snapshot: bool = False


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def inside(path, root):
    if not root.resolve().is_relative_to(PROJECT_ROOT) or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Le chemin sort du dossier autorisé.")
    return path.resolve()


def list_runs():
    if not RUNS.is_dir() or not RUNS.resolve().is_relative_to(PROJECT_ROOT):
        return []
    return sorted((path for path in RUNS.iterdir() if re.fullmatch(r"[0-9a-f]{16}", path.name)
                   and not path.is_symlink() and (path / "status.json").is_file()),
                  key=lambda path: (path / "status.json").stat().st_mtime, reverse=True)


def analyses():
    pilot = OUTPUT / "jour6/soc-pilote"
    sensor_development = OUTPUT / "jour6/soc-dev-t60-t90"
    development = OUTPUT / "jour7/dev-128"
    final = OUTPUT / "jour9/final/evaluation"
    items = [
        Analysis("day9", "Évaluation finale · Jour 9", final / "metrics.json",
                 final / "C-global/incidents.json", final.parent / "rejeu/replay.json"),
        Analysis("day8", "Développement · Jour 8", development.with_suffix(".json"),
                 development.with_suffix(".incidents.ndjson"),
                 OUTPUT / "jour6/rejeu-dev-t60-t90/replay.json", development),
        Analysis("day6", "Pilote · Jour 6", pilot / "metrics.json", pilot / "incidents.json",
                 OUTPUT / "jour6/rejeu-pilote-et/replay.json"),
        Analysis("day6-development", "Rejeu de développement · Jour 6",
                 sensor_development / "metrics.json", sensor_development / "incidents.json",
                 OUTPUT / "jour6/rejeu-dev-t60-t90/replay.json"),
    ]
    for job in list_runs():
        if (job / "metrics.json").is_file():
            status = read_json(job / "status.json")
            items.append(Analysis(job.name, f"{status['capture']} · {job.name[:8]}",
                                  job / "metrics.json", job / "soc/incidents.json", job / "replay/replay.json"))
    available = []
    for entry in items:
        if entry.metrics.is_file() and entry.report.is_file() and (
            not entry.archive or entry.archive.with_suffix(".proofs.ndjson").is_file()
        ):
            available.append(entry)
            continue
        demo = DEMO / entry.id
        if (demo / "metrics.json").is_file() and (demo / "incidents.json.gz").is_file():
            available.append(Analysis(entry.id, entry.label + " · archive partagée",
                                      demo / "metrics.json", demo / "incidents.json.gz", snapshot=True))
    return available


def packet_count(replay):
    if replay and replay.is_file():
        manifest = read_json(replay)
        selection = manifest.get("temporal_selection") or {}
        if "excerpt_packets" in selection:
            return selection["excerpt_packets"]
        # Les rejeux Editcap historiques gardent leur manifeste à côté de l'extrait.
        name = Path(manifest["capture_used"]).with_suffix(".json").name
        candidate = replay.parent.parent / "extraits" / name
        if candidate.is_file():
            excerpt = read_json(candidate)
            if excerpt.get("excerpt_sha256") == manifest["capture_sha256"]:
                return excerpt.get("excerpt_packets", excerpt.get("packet_count"))
    return None


def summary(analysis):
    data = read_json(analysis.metrics)
    if analysis.snapshot:
        return data
    result = {"packets": packet_count(analysis.replay), "non_checksum_reduction": None}
    if analysis.id == "day9":
        global_c = data["variants"]["global"]["C"]
        non_checksum = data["variants"]["hors-checksum"]["C"]
        return {**result, "capture": data["capture"], "alerts": global_c["eligible_native_alerts"],
                "incidents": global_c["incidents"], "enriched": global_c["multi_sensor_incidents"],
                "reduction": global_c["volume_reduction_percent"], "diagnostics": data["diagnostics"],
                "non_checksum_reduction": non_checksum["volume_reduction_percent"],
                "non_checksum_alerts": non_checksum["eligible_native_alerts"],
                "non_checksum_incidents": non_checksum["incidents"]}
    if analysis.id == "day8":
        return {**result, "capture": data["capture_id"], "alerts": data["alerts"],
                "incidents": data["incidents"], "enriched": data["risk_and_retention"]["context_incidents"],
                "reduction": data["reduction_percent"], "diagnostics": data["raw_alert_classes"],
                "non_checksum_reduction": data["non_checksum_reduction_percent"],
                "non_checksum_alerts": data["non_checksum_alerts"],
                "non_checksum_incidents": data["non_checksum_incidents"]}
    metrics = data["suricata"] if analysis.id.startswith("day6") else data["pipeline"]
    return {**result, "capture": data["capture_id"], "alerts": metrics["native_alerts"],
            "incidents": metrics["incidents"], "enriched": metrics["multi_sensor_incidents"],
            "reduction": metrics["alert_reduction_percent"], "ml_signals": metrics["ml_signals"]}


def reports(analysis=None):
    selections = {
        "Rapport académique": PROJECT_ROOT / "reports/rapport_academique.md",
        "Validation du jour 9": PROJECT_ROOT / "reports/validation_jour9.md",
        "Validation du jour 8": PROJECT_ROOT / "reports/validation_jour8.md",
        "Comparaison finale CSV": OUTPUT / "jour9/final/evaluation/comparaison.csv",
        "Métriques ML CSV": MODELS / "evaluation.csv",
        "Comparaison du volume": OUTPUT / "jour9/final/analyse/volume-revue.png",
        "Chronologie et diagnostics": OUTPUT / "jour9/final/analyse/chronologie-diagnostics.png",
        "Matrices de confusion": OUTPUT / "jour9/final/analyse/matrices-jour3.png",
        "Écarts entre capteurs": OUTPUT / "jour9/final/compatibilite/ecarts-ml.png",
    }
    selections = {label: path if path.is_file() else DEMO / "figures" / path.name
                  for label, path in selections.items()}
    if analysis:
        selections.update({"Métriques de l’analyse": analysis.metrics, "Incidents JSON ou NDJSON": analysis.report,
                           "Rapport SOC Markdown": analysis.report.with_name("incidents.md")})
        if analysis.archive:
            selections["Références de preuves NDJSON"] = analysis.archive.with_suffix(".proofs.ndjson")
    roots = (OUTPUT, MODELS, PROJECT_ROOT / "reports")
    return {label: path.resolve() for label, path in selections.items()
            if (path.suffix in {".json", ".ndjson", ".md", ".csv", ".png"} or path.name == "incidents.json.gz")
            and not path.is_symlink()
            and path.is_file() and path.resolve().is_relative_to(PROJECT_ROOT)
            and any(path.resolve().is_relative_to(root.resolve()) for root in roots)}
