"""Créer les archives de consultation légères à partir des analyses locales."""

import gzip
import json
from pathlib import Path
import shutil

from frontend.services.catalog import DEMO, OUTPUT, analyses, summary
from frontend.services.incidents import load_incidents


def main():
    for analysis in analyses():
        if not analysis.id.startswith("day") or analysis.snapshot:
            continue
        destination = DEMO / analysis.id
        destination.mkdir(parents=True, exist_ok=True)
        metrics = summary(analysis)
        rows = load_incidents(analysis)
        if len(rows) != metrics["incidents"]:
            raise ValueError(f"Le nombre d'incidents diverge pour {analysis.id}.")
        for row in rows:
            row.pop("source_ip", None)
            row.pop("destination_ip", None)
            row["summary"] = None
            row["verification_checks"] = []
            for proof in row["evidence"]:
                for key in ("source_ip", "destination_ip", "native_id", "log_sha256", "proof_id", "reference_id"):
                    proof.pop(key, None)
                proof["path"] = {"zeek": "conn.log", "suricata": "eve.json"}.get(proof["sensor"])
        (destination / "metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n",
                                                  encoding="utf-8")
        with (destination / "incidents.json.gz").open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0,
        ) as archive:
            archive.write(json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode())
    figures = DEMO / "figures"
    figures.mkdir(parents=True, exist_ok=True)
    for relative in (
        "jour9/final/evaluation/comparaison.csv",
        "jour9/final/analyse/volume-revue.png",
        "jour9/final/analyse/chronologie-diagnostics.png",
        "jour9/final/analyse/matrices-jour3.png",
        "jour9/final/compatibilite/ecarts-ml.png",
    ):
        path = OUTPUT / relative
        shutil.copyfile(path, figures / path.name)


if __name__ == "__main__":
    main()
