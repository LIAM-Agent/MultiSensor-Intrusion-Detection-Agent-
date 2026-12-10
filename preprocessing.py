"""Lecture et préparation des exports de flux du projet."""

import codecs
import csv
import re
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder

RAW = Path(__file__).resolve().parent / "data" / "raw"
CIC_FEATURES = [
    "flow_duration", "total_fwd_packets", "total_backward_packets",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    "flow_bytes_s", "flow_packets_s", "flow_iat_mean", "packet_length_mean",
    "syn_flag_count",
]
UNSW_CATEGORICAL = ["proto", "service", "state"]
UNSW_FEATURES = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sload", "dload",
    "sinpkt", "dinpkt", "smean", "dmean", *UNSW_CATEGORICAL,
]


def csv_encoding(path):
    """Valider UTF-8 sur le fichier entier et essayer Windows-1252 si nécessaire."""
    for encoding in ("utf-8-sig", "cp1252"):
        decoder = codecs.getincrementaldecoder(encoding)()
        try:
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    decoder.decode(block)
                decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            continue
        return encoding
    raise UnicodeError(f"Encodage non reconnu pour {path}")


def read_flows(path):
    """Retourner les données, l’encodage retenu et les en-têtes d’origine."""
    encoding = csv_encoding(path)
    with path.open(encoding=encoding, newline="") as stream:
        header = next(csv.reader(stream))
    frame = pd.read_csv(path, encoding=encoding, low_memory=False)
    frame.columns = [
        re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
        for name in frame.columns
    ]
    if not frame.columns.is_unique:
        raise ValueError(f"Collision après normalisation des colonnes de {path}")
    return frame, encoding, header


def find_unsw():
    """Repérer les deux partitions officielles sans dépendre de la casse."""
    names = {
        "train": "unsw_nb15_training-set.csv",
        "test": "unsw_nb15_testing-set.csv",
    }
    paths = list(RAW.rglob("*"))
    matches = {}
    for split, name in names.items():
        candidates = [path for path in paths if path.is_file() and path.name.lower() == name]
        if len(candidates) > 1:
            raise ValueError(f"Plusieurs fichiers candidats pour {split} : {candidates}")
        if candidates:
            matches[split] = candidates[0]
    return matches


def prepare_features(frame, dataset):
    """Sélectionner les variables et rendre les infinis imputables."""
    features = CIC_FEATURES if dataset == "cicids2017" else UNSW_FEATURES
    if dataset not in {"cicids2017", "unsw-nb15"}:
        raise ValueError(f"Dataset inconnu : {dataset}")
    features = [*features, "protocol"] if dataset == "cicids2017" and "protocol" in frame else features
    result = frame.loc[:, features].copy()
    for column in result:
        if column in UNSW_CATEGORICAL or column == "protocol":
            values = result[column].astype("string").str.strip().str.lower().replace("", pd.NA)
            result[column] = values.astype(object).where(values.notna(), np.nan)
        else:
            result[column] = pd.to_numeric(result[column], errors="coerce").replace(
                [np.inf, -np.inf], np.nan
            )
    return result


def build_transformer(train):
    """Définir les colonnes à partir du train et retourner un transformeur non ajusté."""
    varying = train.columns[train.nunique(dropna=True) > 1]
    numeric = [column for column in varying if pd.api.types.is_numeric_dtype(train[column])]
    categorical = [column for column in varying if column not in numeric]
    return ColumnTransformer([
        ("numeric", SimpleImputer(strategy="median"), numeric),
        ("categorical", make_pipeline(
            SimpleImputer(strategy="most_frequent"),
            OneHotEncoder(handle_unknown="ignore"),
        ), categorical),
    ])
