"""Appliquer les artefacts sauvegardés aux seuls flux compatibles."""

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import pandas as pd

from config import PROJECT_ROOT
from intrusion_prediction import IntrusionPredictor
from sensors.ml_features import FEATURE_ORDER, UNITS, assess


@dataclass(frozen=True)
class ModelScore:
    event_id: str
    model: str
    score_name: str
    score: float
    threshold: float
    decision: int


@dataclass(frozen=True)
class Abstention:
    event_id: str
    status: str
    reason: str


@dataclass(frozen=True)
class AlertRef:
    event_id: str
    model: str | None = None  # None désigne une alerte native conservée dans flows.
    observation: str | None = None  # Signal Zeek explicite fourni par un appelant.


@lru_cache(maxsize=4)
def model_pair(directory: Path, family: int):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    models = []
    for kind in ("rf", "if"):
        name = f"{kind}_{family}"
        entry = manifest["models"][name]
        order = FEATURE_ORDER[family]
        if (entry["kind"] != kind or tuple(entry["feature_order"]) != order
                or entry["units"] != {key: UNITS[key] for key in order}):
            raise ValueError(f"Schéma ou unités incompatibles pour {name}.")
        models.append(IntrusionPredictor(directory, name))
    return tuple(models)


def detect_anomalies(state: dict) -> dict:
    if "collection_rejections" not in state:
        return {"alerts": []}

    family = state.get("model_family", 10)
    order = FEATURE_ORDER[family]
    alerts, predictions, abstentions = [], [], []
    eligible, values = [], []
    for event in state["flows"]:
        if event.event_type == "alert":
            alerts.append(AlertRef(event.event_id))
        compatibility = assess(event, family)
        if compatibility.status == "confirmed":
            eligible.append(event.event_id)
            values.append(compatibility.values)
        else:
            abstentions.append(Abstention(event.event_id, compatibility.status, compatibility.reason))

    if eligible:
        directory = state.get("model_dir", PROJECT_ROOT / "models" / "jour3").resolve()
        frame = pd.DataFrame(values, columns=order, dtype="float64")
        for predictor in model_pair(directory, family):
            scored = predictor.predict(frame)
            for event_id, score, decision in zip(
                eligible, scored[predictor.score_name], scored["prediction"], strict=True
            ):
                predictions.append(ModelScore(event_id, predictor.model_name, predictor.score_name,
                                              float(score), predictor.threshold, int(decision)))
                if decision:
                    alerts.append(AlertRef(event_id, predictor.model_name))

    return {"alerts": alerts, "predictions": predictions, "abstentions": abstentions,
            "compatible_count": len(eligible)}
