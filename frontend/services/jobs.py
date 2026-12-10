"""Lancer les analyses locales hors du processus Streamlit."""

from contextlib import closing
from dataclasses import dataclass, asdict
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from config import PROJECT_ROOT
from frontend.services.catalog import OUTPUT, RUNS, inside, read_json

INPUT_ROOTS = (PROJECT_ROOT / "data/raw/cicids2017", OUTPUT,
               PROJECT_ROOT / "GeneratedLabelledFlows", PROJECT_ROOT / "MachineLearningCSV")
GIB = 1024**3


def wsl_prefix():
    from dotenv import load_dotenv

    load_dotenv(PROJECT_ROOT / ".env")
    return ("wsl.exe", "-d", os.getenv("SENTINEL_WSL_DISTRO", "Ubuntu"), "--exec") if os.name == "nt" else ()


@dataclass(frozen=True)
class RunRequest:
    mode: str
    source: str
    capture: str
    batch: int = 512
    limit: int = 2000
    family: int = 10
    index: bool = False
    zeek_source: str = ""
    offset: int = 0
    duration: int = 0


def local_input(name, suffixes):
    if not name or "\x00" in name:
        raise ValueError("Sélectionner un fichier local autorisé.")
    path = (PROJECT_ROOT / name).resolve(strict=True)
    if (not path.is_relative_to(PROJECT_ROOT)
            or not any(path.is_relative_to(root.resolve()) for root in INPUT_ROOTS)
            or not path.is_file() or path.suffix.lower() not in suffixes
            or not 0 < path.stat().st_size <= 16 * GIB):
        raise ValueError("Format, taille ou dossier source non autorisé.")
    return path


def choices(mode):
    if mode == "csv":
        paths = [p for root in INPUT_ROOTS if root != OUTPUT and root.is_dir()
                 for p in root.rglob("*.csv")
                 if p.name.endswith(".pcap_ISCX.csv") and p.resolve().is_relative_to(root.resolve())]
    elif mode == "pcap":
        paths = [p for root in INPUT_ROOTS[:2] if root.is_dir() for p in root.rglob("*")
                 if p.suffix.lower() in {".pcap", ".pcapng"} and p.resolve().is_relative_to(root.resolve())]
    else:
        paths = [p for p in OUTPUT.rglob("eve.json") if p.resolve().is_relative_to(OUTPUT.resolve())]
    return sorted({p.relative_to(PROJECT_ROOT).as_posix() for p in paths if p.is_file()})


def validate(request):
    from itertools import islice
    from sensors.readers import Source, records

    if request.mode not in {"csv", "pcap", "logs"}:
        raise ValueError("Mode d’analyse inconnu.")
    if not re.fullmatch(r"[\w.-]{1,96}", request.capture):
        raise ValueError("Identifiant de capture de 1 à 96 caractères, sans espace.")
    if not 1 <= request.batch <= 4096 or not 1 <= request.limit <= 1_000_000 or request.family not in {4, 10}:
        raise ValueError("Taille de lot, limite d’événements ou famille invalide.")
    if not 0 <= request.offset <= 86_400 or not 0 <= request.duration <= 3600:
        raise ValueError("Tranche temporelle invalide.")
    allowed = {"csv": {".csv"}, "pcap": {".pcap", ".pcapng"}, "logs": {".json", ".ndjson"}}
    path = local_input(request.source, allowed[request.mode])
    zeek = None
    if request.mode == "pcap":
        from pcap_excerpt_day6 import FORMATS, SHB

        with path.open("rb") as stream:
            if stream.read(4) not in {*FORMATS, SHB}:
                raise ValueError("En-tête PCAP ou PCAPNG invalide.")
        if not request.duration and (request.offset or path.stat().st_size > GIB):
            raise ValueError("Une durée est requise pour un décalage ou un PCAP de plus de 1 Gio.")
    else:
        kind = "cicids2017" if request.mode == "csv" else "suricata"
        first = next(records(Source(kind, path, request.capture)), None)
        if first is None or first.value is None or (kind == "suricata" and first.value.get("event_type") not in {"flow", "alert"}):
            raise ValueError("Le fichier ne correspond pas à un CSV de flux CICIDS2017 ou à un journal EVE exploitable.")
        if request.mode == "logs" and request.zeek_source:
            zeek = local_input(request.zeek_source, {".log", ".json", ".ndjson"})
            first = next(islice(records(Source("zeek", zeek, request.capture)), 1), None)
            if first is None or not first.value or "ts" not in first.value:
                raise ValueError("Le fichier Zeek doit être un journal de connexions.")
    return path, zeek


def update(directory, **state):
    status = directory / "status.json"
    current = read_json(status) if status.exists() else {}
    temp = directory / "status.tmp"
    temp.write_text(json.dumps({**current, **state}, ensure_ascii=False), encoding="utf-8")
    temp.replace(status)


def start(request):
    validate(request)
    RUNS.mkdir(parents=True, exist_ok=True)
    directory = inside(RUNS / uuid4().hex[:16], RUNS)
    directory.mkdir(exist_ok=False)
    (directory / "request.json").write_text(json.dumps(asdict(request)), encoding="utf-8")
    update(directory, state="queued", phase="En attente", capture=request.capture)
    try:
        with (directory / "execution.log").open("wb") as log:
            child = subprocess.Popen(
                [sys.executable, "-m", "frontend.services.jobs", directory.name], cwd=PROJECT_ROOT,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
    except OSError:
        update(directory, state="error", phase="Impossible de démarrer le processus Python")
        raise
    return directory, child


def replay_command(capture, output):
    prefix = wsl_prefix()
    rules = os.getenv("SENTINEL_SURICATA_RULES", "/var/lib/suricata/rules/suricata.rules")
    configuration = os.getenv("SENTINEL_SURICATA_CONFIG", "/etc/suricata/suricata.yaml")
    return [*prefix, "bash", "sensors/replay_day6.sh",
            inside(capture, PROJECT_ROOT).relative_to(PROJECT_ROOT).as_posix(),
            inside(output, PROJECT_ROOT).relative_to(PROJECT_ROOT).as_posix(),
            rules, "-", configuration]


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(request, directory):
    from config import Settings
    from main import run_source
    from orchestration.graph import build_graph
    from pcap_excerpt_day6 import extract
    from sensor_day6 import input_logs
    from sensors.context import ZeekContext
    from sensors.readers import Source
    from storage.elastic_index import PipelineExport

    source, zeek = validate(request)
    capture = request.capture
    kind = "cicids2017" if request.mode == "csv" else "suricata"
    if request.mode == "pcap":
        if os.name == "nt" and not shutil.which("wsl.exe"):
            raise ValueError("WSL Ubuntu est requis pour Zeek et Suricata.")
        if request.duration:
            update(directory, phase="Extraction de la fenêtre PCAP")
            excerpt = directory / "extrait.pcapng"
            extract(source, excerpt, offset_seconds=request.offset, duration_seconds=request.duration)
            source = excerpt
        update(directory, phase="Rejeu hors ligne Zeek et Suricata")
        replay = directory / "replay"
        subprocess.run(replay_command(source, replay), cwd=PROJECT_ROOT, check=True,
                       stdin=subprocess.DEVNULL, timeout=3600)
        input_logs(replay)
        source, zeek = replay / "suricata/eve.json", replay / "zeek/conn.log"

    settings = Settings.from_env()
    source = Source(kind, source, capture)
    metadata = None
    if kind == "cicids2017":
        prepared_root = PROJECT_ROOT / "data/processed/cicids2017/correlation"
        candidate = prepared_root / source.path.with_suffix(".parquet").name
        historical_csv = PROJECT_ROOT / "data/raw/cicids2017/GeneratedLabelledFlows" / source.path.name
        if candidate.is_file() and source.path == historical_csv.resolve() and capture == source.path.name:
            metadata = inside(candidate, prepared_root)
    output = directory / "soc"
    exporter = PipelineExport(source, output) if request.index else None
    node_seconds = {}
    zeek_metrics = None

    with TemporaryDirectory(prefix="sentinel-") as temp, closing(sqlite3.connect(Path(temp) / "zeek.sqlite")) as db:
        context = None
        if zeek:
            update(directory, phase="Préparation du contexte Zeek")
            context = ZeekContext(db)
            if exporter:
                exporter.hashes["zeek"] = sha256(zeek)
            zeek_metrics = run_source(build_graph(), settings, Source("zeek", zeek, capture),
                                      batch_size=request.batch, limit=request.limit, family=request.family,
                                      observe_batch=context.add_batch)

        update(directory, phase="Exécution des quatre agents LangGraph")
        result = run_source(build_graph(node_seconds=node_seconds), settings, source,
                            batch_size=request.batch, limit=request.limit, family=request.family,
                            metadata_path=metadata, output_dir=output, observation_lookup=context,
                            observe_incidents=exporter.append if exporter else None)
        if result["valid"] == 0:
            raise ValueError("Aucun événement exploitable dans la limite choisie.")
    index = None
    if exporter:
        update(directory, phase="Import optionnel Elasticsearch", agents="done")
        index = exporter.publish("ids-sentinel-" + directory.name)
    metrics = {"capture_id": capture, "pipeline": result, "zeek": zeek_metrics,
               "node_seconds": {key: round(value, 6) for key, value in node_seconds.items()},
               "indexation": index, "metadata": bool(metadata), "event_limit": request.limit}
    with (directory / "metrics.json").open("x", encoding="utf-8") as stream:
        json.dump(metrics, stream, ensure_ascii=False, indent=2)
    return metrics


def worker(identifier):
    if not re.fullmatch(r"[0-9a-f]{16}", identifier):
        raise ValueError("Identifiant d’exécution invalide.")
    directory = inside(RUNS / identifier, RUNS)
    update(directory, state="running", phase="Validation des entrées")
    try:
        report = run(RunRequest(**read_json(directory / "request.json")), directory)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        update(directory, state="error", phase=str(error))
        raise
    except Exception:
        update(directory, state="error", phase="Erreur interne. Consulter le journal.")
        raise
    index = report["indexation"] or {}
    update(directory, state="done", phase="Rapports disponibles", agents="done",
           indexation=index.get("status"))


if __name__ == "__main__":
    worker(sys.argv[1])
