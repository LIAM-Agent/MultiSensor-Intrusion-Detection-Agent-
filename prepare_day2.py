"""Préparer les partitions CICIDS2017 et auditer leur provenance."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.utils.class_weight import compute_class_weight

from preprocessing import RAW, CIC_FEATURES, build_transformer, prepare_features, read_flows

OUTPUT = RAW.parent / "processed" / "cicids2017"
SPLIT_BY_DAY = {
    "monday": "train", "tuesday": "validation", "wednesday": "train",
    "thursday": "train", "friday": "test",
}
META = ["source_ip", "destination_ip", "source_port", "destination_port",
        "protocol", "timestamp", "flow_id"]
WEB_LABELS = {
    f"Web Attack {separator} {suffix}": f"Web Attack – {suffix}"
    for separator in ("�", "–", "-")
    for suffix in ("Brute Force", "XSS", "Sql Injection")
}


def encode_labels(labels):
    """Garder la catégorie corrigée et encoder BENIGN à zéro."""
    category = labels.astype("string").str.strip().replace(WEB_LABELS)
    if category.isna().any() or category.eq("").any():
        raise ValueError("Cible absente ou vide")
    return category, category.ne("BENIGN").astype("uint8")


def split_for(capture):
    return SPLIT_BY_DAY[capture.split("-", 1)[0].lower()]


def undersample(target, ratio, seed=42):
    """Conserver tous les positifs et tirer des indices négatifs sans remise."""
    classes = np.unique(target)
    if not np.array_equal(classes, [0, 1]) or not 0 < ratio <= 1:
        raise ValueError("Deux classes binaires et un ratio dans ]0, 1] sont requis")
    attack = np.flatnonzero(np.asarray(target) == 1)
    normal = np.flatnonzero(np.asarray(target) == 0)
    keep = int(len(attack) / ratio)
    if not len(attack) <= keep <= len(normal):
        raise ValueError("Ratio irréalisable par retrait des seuls flux normaux")
    rng = np.random.default_rng(seed)
    return np.sort(np.concatenate([attack, rng.choice(normal, keep, replace=False)]))


def correlation_metadata(frame, capture):
    """Conserver les valeurs source et exposer une horloge locale à valider."""
    usable = ~frame.isna().all(axis=1)
    events = frame.loc[usable, META + ["label"]].copy().rename(columns={"label": "label_original"})
    events.insert(0, "source_row", events.index.to_numpy())
    events.insert(0, "capture", capture)
    timestamp = pd.to_datetime(events.timestamp, format="mixed", dayfirst=True, errors="coerce")
    if "afternoon" in capture.lower() or "infilteration" in capture.lower():
        # Les créneaux d'après-midi utilisent aussi des heures sur 12 h.
        afternoon = timestamp.dt.hour.lt(12)
        timestamp = timestamp.where(~afternoon, timestamp + pd.Timedelta(hours=12))
    elif capture.split("-", 1)[0].lower() in {"monday", "tuesday", "wednesday"}:
        # Les captures couvrent le créneau diurne documenté (environ 9 h à 17 h).
        afternoon = timestamp.dt.hour.lt(8)
        timestamp = timestamp.where(~afternoon, timestamp + pd.Timedelta(hours=12))
    events["timestamp_local_candidate"] = timestamp
    return events.sort_values(["timestamp_local_candidate", "source_row"])


def distribution(frame, universe=()):
    counts = frame.label_category.value_counts()
    n = len(frame)
    normal = int(frame.target.eq(0).sum())
    return dict(rows=n, normal=normal, intrusion=n-normal,
                normal_pct=100*normal/n, intrusion_pct=100*(n-normal)/n,
                categories={str(k): int(v) for k, v in counts.items()},
                category_pct={str(k): 100*int(v)/n for k, v in counts.items()},
                absent=sorted(set(universe)-set(counts.index)))


def fingerprint(frame):
    # Forcer une représentation numérique commune entre fichiers et exports.
    chunks = []
    for start in range(0, len(frame), 100_000):
        numbers = frame.iloc[start:start+100_000].astype("float64")
        numbers = numbers.mask(numbers.eq(0), 0.0)
        chunks.append(pd.util.hash_pandas_object(numbers, index=False).to_numpy())
    return np.concatenate(chunks)


def association_audit(ml, flows, common):
    """Évaluer les candidats uniques par signature, sans jointure par rang."""
    left = pd.Series(fingerprint(ml[common]), name="signature")
    right = pd.Series(fingerprint(flows[common]), name="signature")
    left_counts = left.value_counts()
    right_counts = right.value_counts()
    pairs = left_counts.to_frame("ml").join(right_counts.rename("flows"), how="left")
    unique = pairs.ml.eq(1) & pairs.flows.eq(1)
    return dict(shared_features=len(common), unique_candidates=int(unique.sum()),
                ambiguous_ml_rows=int(pairs.loc[pairs.flows.notna() & ~unique, "ml"].sum()),
                unmatched_ml_rows=int(pairs.loc[pairs.flows.isna(), "ml"].sum()))


def build():
    """Écrire une seule matrice par split et des indices pour les variantes."""
    OUTPUT.mkdir(parents=True, exist_ok=True)
    correlation = OUTPUT / "correlation"
    correlation.mkdir(exist_ok=True)
    parts = {split: [] for split in ("train", "validation", "test")}
    signatures = {split: [] for split in parts}
    captures = {}
    ml_dir = RAW / "cicids2017" / "MachineLearningCSV"
    flow_dir = RAW / "cicids2017" / "GeneratedLabelledFlows"
    paths = sorted(ml_dir.rglob("*.csv"))
    if len(paths) != 8 or {p.name for p in paths} != {p.name for p in flow_dir.glob("*.csv")}:
        raise ValueError("Les huit paires de captures CICIDS2017 sont requises")

    for path in paths:
        capture = path.name
        split = split_for(capture)
        ml, _, _ = read_flows(path)
        flows, _, _ = read_flows(flow_dir / capture)
        category, target = encode_labels(ml.label)
        selected = prepare_features(ml, "cicids2017")
        common = [c for c in ml if c in flows and c != "label"
                  and pd.api.types.is_numeric_dtype(ml[c])
                  and pd.api.types.is_numeric_dtype(flows[c])]
        signatures[split].append(fingerprint(ml[common]))
        events = correlation_metadata(flows, capture)
        events.to_parquet(correlation / (capture.removesuffix(".csv") + ".parquet"), index=False)
        event_category, _ = encode_labels(events.label_original)
        if category.value_counts().to_dict() != event_category.value_counts().to_dict():
            raise ValueError(f"Effectifs divergents entre exports pour {capture}")
        valid_flows = flows.loc[events.source_row, common]
        audit = association_audit(ml, valid_flows, common)
        captures[capture] = dict(split=split, ml_rows=len(ml), correlation_rows=len(events),
            all_empty_removed=len(flows)-len(events),
            missing_metadata={k: int(v) for k, v in events[META + ["label_original"]].isna().sum().items()},
            invalid_timestamp=int(events.timestamp_local_candidate.isna().sum()),
            timestamps_with_seconds=int(events.timestamp.str.count(":").eq(2).sum()),
            local_min=str(events.timestamp_local_candidate.min()),
            local_max=str(events.timestamp_local_candidate.max()),
            repeated_flow_id=int(events.flow_id.duplicated().sum()),
            raw_labels={str(k): int(v) for k,v in ml.label.value_counts().items()},
            association=audit)
        parts[split].append(selected.assign(capture=capture, source_row=ml.index,
                                           label_original=ml.label, label_category=category,
                                           target=target))
        del ml, flows, events, valid_flows, selected
        print(capture, split, flush=True)

    parts = {name: pd.concat(frames, ignore_index=True) for name, frames in parts.items()}
    universe = set().union(*(set(p.label_category)-{"BENIGN"} for p in parts.values()))
    train = parts["train"]
    transformer = build_transformer(train[CIC_FEATURES]).fit(train[CIC_FEATURES])
    feature_order = list(transformer.get_feature_names_out())
    feature_order = [name.removeprefix("numeric__") for name in feature_order]
    joblib.dump(transformer, OUTPUT / "preprocessing.joblib")
    partition_stats, selected_signatures, model_signatures = {}, {}, {}
    for name, frame in parts.items():
        matrix = transformer.transform(frame[CIC_FEATURES])
        if not np.isfinite(matrix).all():
            raise ValueError(f"Matrice non finie pour {name}")
        values = pd.DataFrame(matrix, columns=feature_order)
        values.join(frame[["target", "label_original", "label_category", "capture", "source_row"]]).to_parquet(
            OUTPUT / f"{name}.parquet", index=False)
        partition_stats[name] = distribution(frame, universe) | {"features": len(feature_order)}
        selected_signatures[name] = fingerprint(frame[CIC_FEATURES])
        model_signatures[name] = fingerprint(values)

    normal_positions = np.flatnonzero(train.target.to_numpy() == 0)
    np.save(OUTPUT / "isolation_normal_indices.npy", normal_positions)
    weights = compute_class_weight(class_weight="balanced", classes=np.array([0, 1]), y=train.target)
    strategies = {}
    for ratio in (0.5, 1.0):
        filename = f"undersample_{ratio:g}_indices.npy"
        indices = undersample(train.target, ratio)
        np.save(OUTPUT / filename, indices)
        strategies[str(ratio)] = distribution(train.iloc[indices], universe) | {
            "indices": filename, "seed": 42, "minority_to_majority": ratio,
        }
    if not all(s["intrusion"] == partition_stats["train"]["intrusion"] for s in strategies.values()):
        raise ValueError("Le sous-échantillonnage a modifié la classe positive")

    raw_signatures = {name: np.concatenate(arrays) for name, arrays in signatures.items()}
    overlap = {}
    for left, right in (("train", "validation"), ("train", "test"), ("validation", "test")):
        overlap[f"{left}/{right}"] = {}
        for key, source in (("all_common_raw", raw_signatures), ("selected_clean", selected_signatures),
                            ("imputed_model", model_signatures)):
            shared = np.intersect1d(source[left], source[right])
            overlap[f"{left}/{right}"][key] = {
                "distinct_shared": len(shared),
                left: int(np.isin(source[left], shared).sum()),
                right: int(np.isin(source[right], shared).sum()),
            }
    manifest = {
        "captures": captures, "partitions": partition_stats,
        "feature_candidates": CIC_FEATURES, "feature_order": feature_order,
        "preprocessing": {
            "fit_split": "train", "missing_and_infinite": "median",
            "dropped_constant_or_empty": sorted(set(CIC_FEATURES)-set(feature_order)),
            "median": dict(zip(feature_order, transformer.named_transformers_["numeric"].statistics_)),
            "encodings": {},
        },
        "label_mapping": {"BENIGN": 0, "other_observed_categories": 1},
        "web_label_mapping": WEB_LABELS,
        "class_weights": {str(i): float(w) for i, w in enumerate(weights)},
        "strategies": {"A": {"class_weight": None, "distribution": partition_stats["train"]},
                       "B": {"class_weight": "balanced", "distribution": partition_stats["train"]},
                       "C": strategies},
        "isolation_normal_rows": len(normal_positions),
        "cross_split_fingerprints": overlap,
    }
    (OUTPUT / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2,
                                                    allow_nan=False), encoding="utf-8")
    print(OUTPUT, flush=True)


if __name__ == "__main__":
    build()
