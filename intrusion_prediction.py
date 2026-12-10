"""Inférence binaire par modèle sur des caractéristiques au format CICIDS2017."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


class IntrusionPredictor:
    """Charger un couple estimateur/transformeur issu d’un dossier local approuvé."""

    def __init__(self, directory: Path, model_name: str):
        directory = Path(directory)
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        entry = manifest["models"][model_name]
        self.features = tuple(entry["feature_order"])
        self.threshold = float(entry["threshold"])
        self.kind = entry["kind"]
        self.score_name = entry["score_name"]
        self.model_name = model_name
        self.model = joblib.load(directory / entry["model"])
        self.transformer = joblib.load(directory / entry["transformer"])
        if (self.kind not in {"rf", "if", "dummy"} or not np.isfinite(self.threshold)
                or tuple(self.transformer.feature_names_in_) != self.features
                or self.model.n_features_in_ != len(self.features)):
            raise ValueError("Artefacts et manifeste incompatibles.")

    def transform(self, frame: pd.DataFrame) -> np.ndarray:
        """Vérifier le schéma exact et appliquer l’imputation correspondant au modèle."""
        if not isinstance(frame, pd.DataFrame) or tuple(frame.columns) != self.features:
            raise ValueError(f"Colonnes attendues dans cet ordre : {self.features}")
        if frame.empty:
            raise ValueError("Au moins une observation est requise.")
        if any(not pd.api.types.is_numeric_dtype(dtype) or pd.api.types.is_bool_dtype(dtype)
               or pd.api.types.is_complex_dtype(dtype) for dtype in frame.dtypes):
            raise TypeError("Les caractéristiques doivent avoir un type numérique réel.")
        matrix = self.transformer.transform(frame.replace([np.inf, -np.inf], np.nan))
        matrix = np.asarray(matrix, dtype=np.float32)
        if not np.isfinite(matrix).all():
            raise ValueError("Le prétraitement a produit une valeur non finie.")
        return matrix

    def score(self, frame: pd.DataFrame) -> np.ndarray:
        """Retourner un score croissant vers la classe intrusion ou anomalie."""
        matrix = self.transform(frame)
        if self.kind == "if":
            return -self.model.score_samples(matrix)
        return self.model.predict_proba(matrix)[:, list(self.model.classes_).index(1)]

    def predict(self, frame: pd.DataFrame) -> pd.DataFrame:
        """Retourner séparément le score du modèle et la décision binaire."""
        score = self.score(frame)
        return pd.DataFrame({
            "model": self.model_name,
            self.score_name: score,
            "threshold": self.threshold,
            "prediction": (score >= self.threshold).astype("uint8"),
        }, index=frame.index)
