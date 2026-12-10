"""Entraînement reproductible du jour 3 sur les matrices du jour 2."""

import argparse
import hashlib
import json
import platform
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (average_precision_score, precision_recall_curve,
                             roc_auc_score, roc_curve)

from prepare_day2 import OUTPUT, fingerprint
from preprocessing import CIC_FEATURES

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "models" / "jour3"
FOUR = ["flow_duration", "total_fwd_packets", "total_backward_packets", "flow_packets_s"]
UNITS = dict(zip(CIC_FEATURES, ["µs", "paquets", "paquets", "octets", "octets",
                              "octets/s", "paquets/s", "µs", "octets", "nombre"]))
BUDGET = .01
RF_PARAMS = dict(n_estimators=24, max_depth=12, min_samples_leaf=12, max_features="sqrt",
                 max_samples=160_000, n_jobs=4, random_state=42)
IF_PARAMS = dict(n_estimators=64, max_samples=1024, contamination="auto",
                 n_jobs=4, random_state=42)


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf-8")


def counts_metrics(tn, fp, fn, tp):
    def divide(a, b):
        return a / b if b else 0.0

    precision = divide(tp, tp+fp)
    recall = divide(tp, tp+fn)
    fpr = divide(fp, fp+tn)
    f1 = divide(2*tp, 2*tp+fp+fn)
    return dict(accuracy=divide(tp+tn, tp+tn+fp+fn), balanced_accuracy=(recall+1-fpr)/2,
                precision=precision, recall=recall, f1=f1,
                macro_f1=(f1+divide(2*tn, 2*tn+fp+fn))/2, fpr=fpr,
                fnr=divide(fn, fn+tp), tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp))


def metrics(y, score, threshold):
    pred = score >= threshold
    positive = y == 1
    tp = np.count_nonzero(pred & positive)
    fp = np.count_nonzero(pred & ~positive)
    result = counts_metrics(len(y)-int(positive.sum())-fp, fp, int(positive.sum())-tp, tp)
    result.update(roc_auc=float(roc_auc_score(y, score)),
                  average_precision=float(average_precision_score(y, score)))
    return result


def choose_threshold(y, score):
    """Maximiser le rappel sur validation sous la contrainte de 1 % de FPR."""
    fpr, tpr, thresholds = roc_curve(y, score, drop_intermediate=False)
    allowed = np.flatnonzero(fpr <= BUDGET)
    # Départage : moins de faux positifs, puis seuil plus haut.
    best = min(allowed, key=lambda i: (-tpr[i], fpr[i], -thresholds[i]))
    threshold = thresholds[best]
    if not np.isfinite(threshold):
        threshold = np.nextafter(score.max(), np.inf)
    return float(threshold)


def threshold_table(y, values, threshold, kind):
    grid = np.linspace(.1, .9, 9) if kind == "rf" else np.quantile(values, [.5, .8, .9, .95, .98, .99, .995])
    rows = []
    positives = y == 1
    for candidate in sorted(set([float(v) for v in grid] + [threshold])):
        pred = values >= candidate
        fp = np.count_nonzero(pred & ~positives)
        tp = np.count_nonzero(pred & positives)
        normal = np.count_nonzero(~positives)
        attacks = len(y)-normal
        rows.append(dict(threshold=candidate, selected=candidate == threshold,
                         **counts_metrics(normal-fp, fp, attacks-tp, tp)))
    return rows


def scores(kind, model, matrix):
    if kind == "if":
        return -model.score_samples(matrix)
    return model.predict_proba(matrix)[:, list(model.classes_).index(1)]


def verify_split(name, manifest, features):
    frame = pd.read_parquet(OUTPUT / f"{name}.parquet")
    if list(frame.columns[:len(features)]) != features or not np.isfinite(frame[features]).all().all():
        raise ValueError(f"Caractéristiques invalides : {name}")
    expected = manifest["partitions"][name]
    captures = {c for c, item in manifest["captures"].items() if item["split"] == name}
    if (len(frame) != expected["rows"] or frame.target.sum() != expected["intrusion"]
            or set(frame.capture) != captures or frame.duplicated(["capture", "source_row"]).any()
            or not np.array_equal(frame.target.to_numpy(), frame.label_category.ne("BENIGN"))
            or frame.label_category.value_counts().to_dict() != expected["categories"]):
        raise ValueError(f"Distribution ou provenance invalide : {name}")
    return frame


def fit_candidate(name, kind, estimator, x, y, val_x, val_y, strategy, records):
    start = time.perf_counter()
    if kind == "if":
        estimator.fit(x)
    else:
        estimator.fit(x, y)
    elapsed = time.perf_counter()-start
    start = time.perf_counter()
    val_scores = scores(kind, estimator, val_x)
    val_seconds = time.perf_counter()-start
    threshold = .5 if kind == "dummy" else choose_threshold(val_y, val_scores)
    result = dict(name=name, kind=kind, strategy=strategy, threshold=threshold, train_rows=len(x),
                  train_seconds=elapsed, validation_inference_seconds=val_seconds,
                  parameters=estimator.get_params(), validation=metrics(val_y, val_scores, threshold))
    if kind == "rf":
        result["validation_default"] = metrics(val_y, val_scores, .5)
    records.append(result)
    stats = result["validation"]
    print(f"{name} : fit {elapsed:.1f}s, seuil {threshold:.6f}, rappel {stats['recall']:.4f}, "
          f"FPR {stats['fpr']:.4f}", flush=True)
    return estimator, result, val_scores


def rank(candidate):
    record = candidate[1]["validation"]
    return (record["recall"], -record["fpr"], record["average_precision"])


def evaluate(run):
    run.mkdir(parents=True, exist_ok=False)
    manifest = json.loads((OUTPUT / "manifest.json").read_text(encoding="utf-8"))
    features = manifest["feature_order"]
    if features != CIC_FEATURES:
        raise ValueError("Ordre du manifeste jour 2 inattendu")
    transformer = joblib.load(OUTPUT / "preprocessing.joblib")
    if list(transformer.feature_names_in_) != features:
        raise ValueError("Transformeur jour 2 incompatible")
    train = verify_split("train", manifest, features)
    val = verify_split("validation", manifest, features)
    x = train[features].to_numpy(dtype=np.float32)
    v = val[features].to_numpy(dtype=np.float32)
    y, vy = train.target.to_numpy(), val.target.to_numpy()
    ix = {"A": slice(None), "B": slice(None)}
    for name, ratio in (("C1", ".5"), ("C2", "1.0")):
        key = "0.5" if ratio == ".5" else ratio
        plan = manifest["strategies"]["C"][key]
        ids = np.load(OUTPUT / plan["indices"])
        if (np.any(ids < 0) or np.any(ids >= len(y)) or np.any(np.diff(ids) <= 0)
                or int(y[ids].sum()) != plan["intrusion"]
                or len(ids)-int(y[ids].sum()) != plan["normal"]
                or not np.array_equal(ids[y[ids] == 1], np.flatnonzero(y == 1))):
            raise ValueError(f"Indices invalides : {name}")
        ix[name] = ids
    normal = np.load(OUTPUT / "isolation_normal_indices.npy")
    if not np.array_equal(normal, np.flatnonzero(y == 0)):
        raise ValueError("Indices Isolation Forest invalides")

    records = []
    dummy = fit_candidate("dummy_10", "dummy", DummyClassifier(strategy="most_frequent"),
                          x, y, v, vy, "most_frequent", records)
    candidates = []
    for name, indices in ix.items():
        weight = "balanced" if name == "B" else None
        candidates.append(fit_candidate(f"RF-{name}", "rf", RandomForestClassifier(
            **RF_PARAMS, class_weight=weight), x[indices], y[indices], v, vy, name, records))
        write_json(run / "validation_progress.json", records)
    base_best = max(candidates, key=rank)
    strategy = base_best[1]["strategy"]
    tuned = [base_best]
    for label, changes in (("depth16", {"max_depth": 16}), ("leaf32", {"min_samples_leaf": 32})):
        params = RF_PARAMS | changes
        tuned.append(fit_candidate(f"RF-{strategy}-{label}", "rf", RandomForestClassifier(
            **params, class_weight="balanced" if strategy == "B" else None),
            x[ix[strategy]], y[ix[strategy]], v, vy, strategy, records))
        write_json(run / "validation_progress.json", records)
    rf10 = max(tuned, key=rank)
    if10 = fit_candidate("IF-10", "if", IsolationForest(**IF_PARAMS), x[normal], None, v, vy,
                         "benign_only", records)

    # L’imputation précédente a utilisé les médianes des mêmes lignes du train.
    # Ajuster un transformeur à quatre entrées sur la projection du train et
    # vérifier que ses médianes correspondent à celles apprises avant imputation.
    four_transformer = SimpleImputer(strategy="median").fit(train[FOUR])
    median = manifest["preprocessing"]["median"]
    if not np.array_equal(four_transformer.statistics_, [median[col] for col in FOUR]):
        raise ValueError("Médianes quatre variables différentes de la référence train")
    xb = four_transformer.transform(train[FOUR]).astype(np.float32)
    vb = four_transformer.transform(val[FOUR]).astype(np.float32)
    rf4 = fit_candidate("RF-4", "rf", RandomForestClassifier(**rf10[0].get_params()),
                        xb[ix[strategy]], y[ix[strategy]], vb, vy, strategy, records)
    if4 = fit_candidate("IF-4", "if", IsolationForest(**IF_PARAMS), xb[normal], None, vb, vy,
                        "benign_only", records)
    selected = {"dummy_10": dummy, "rf_10": rf10, "if_10": if10, "rf_4": rf4, "if_4": if4}

    files = {10: "transformer_10.joblib", 4: "transformer_4.joblib"}
    joblib.dump(transformer, run / files[10])
    joblib.dump(four_transformer, run / files[4])
    model_meta, thresholds, importance, histogram = {}, [], [], []
    for key, (model, record, val_scores) in selected.items():
        size = int(key.split("_")[-1])
        names = FOUR if size == 4 else features
        filename = f"{key}.joblib"
        joblib.dump(model, run / filename, compress=3)
        model_meta[key] = dict(**record, model=filename, model_bytes=(run / filename).stat().st_size,
                               transformer=files[size], feature_order=names,
                               units={col: UNITS[col] for col in names},
                               score_name={"rf": "random_forest_score", "if": "anomaly_score",
                                           "dummy": "baseline_score"}[record["kind"]])
        thresholds.extend(dict(model=key, **row) for row in threshold_table(
            vy, val_scores, record["threshold"], record["kind"]))
        if record["kind"] == "rf":
            importance.extend(dict(model=key, feature=col, importance=float(value))
                              for col, value in zip(names, model.feature_importances_))
        if record["kind"] == "if":
            edges = np.linspace(val_scores.min(), val_scores.max(), 51)
            for label in (0, 1):
                freq, _ = np.histogram(val_scores[vy == label], bins=edges)
                histogram.extend(dict(model=key, label=label, bin_left=a, bin_right=b, count=int(count))
                                 for a, b, count in zip(edges[:-1], edges[1:], freq))
    write_json(run / "selection.json", {"validation_fpr_budget": BUDGET, "models": model_meta,
                                        "candidates": records})
    print("Sélection figée avant lecture du test.", flush=True)

    test = verify_split("test", manifest, features)
    ty = test.target.to_numpy()
    matrices = {10: test[features].to_numpy(dtype=np.float32),
                4: four_transformer.transform(test[FOUR]).astype(np.float32)}
    novel = {}
    for size, names in ((10, features), (4, FOUR)):
        novel[size] = ~np.isin(fingerprint(test[names]), np.unique(fingerprint(train[names])))
    comparison_novel = novel[10] & novel[4]
    seen_categories = set(train.label_category) - {"BENIGN"}
    unseen_attack = (ty == 1) & ~test.label_category.isin(seen_categories).to_numpy()
    evaluation, per_category, curve_rows, reference = [], [], [], {}
    for key, (model, record, _) in selected.items():
        size = int(key.split("_")[-1])
        start = time.perf_counter()
        score = scores(record["kind"], model, matrices[size])
        elapsed = time.perf_counter()-start
        threshold = record["threshold"]
        model_meta[key]["test_inference_seconds"] = elapsed
        pred = score >= threshold
        for subset, mask in (("all", np.ones(len(ty), dtype=bool)), ("signature_absent", novel[size]),
                             ("signature_absent_both", comparison_novel)):
            result = metrics(ty[mask], score[mask], threshold)
            evaluation.append(dict(model=key, subset=subset, rows=int(mask.sum()), **result))
        for label in sorted(set(test.label_category)-{"BENIGN"}):
            mask = (test.label_category == label).to_numpy()
            per_category.append(dict(model=key, category=label, rows=int(mask.sum()),
                                      detected=int(pred[mask].sum()), recall=float(pred[mask].mean()),
                                      unseen_in_training=label not in seen_categories))
        per_category.append(dict(model=key, category="Toutes les intrusions inédites",
                                 rows=int(unseen_attack.sum()), detected=int(pred[unseen_attack].sum()),
                                 recall=float(pred[unseen_attack].mean()), unseen_in_training=True))
        fpr, recall, _ = roc_curve(ty, score)
        pr_precision, pr_recall, _ = precision_recall_curve(ty, score)
        for curve, a, b in (("roc", fpr, recall), ("pr", pr_recall, pr_precision)):
            positions = np.linspace(0, len(a)-1, min(len(a), 2500), dtype=int)
            curve_rows.extend(dict(model=key, curve=curve, x=float(a[i]), y=float(b[i]))
                              for i in positions)
        positions = np.linspace(0, len(ty)-1, 32, dtype=int)
        reloaded = joblib.load(run / model_meta[key]["model"])
        restored = scores(record["kind"], reloaded, matrices[size][positions])
        if not np.allclose(score[positions], restored, rtol=0, atol=1e-12):
            raise ValueError(f"Écart après rechargement : {key}")
        reference[key] = dict(rows=positions.tolist(), scores=score[positions].tolist(),
                              predictions=pred[positions].astype(int).tolist())

    for filename, data in (("evaluation", evaluation), ("category_recall", per_category),
                           ("curves", curve_rows), ("thresholds", thresholds),
                           ("feature_importance", importance), ("isolation_histogram", histogram)):
        pd.DataFrame(data).to_csv(run / f"{filename}.csv", index=False)
    write_json(run / "reference_predictions.json", reference)
    write_json(run / "manifest.json", {
        "training_scope": "CICIDS2017", "seed": 42, "validation_fpr_budget": BUDGET,
        "data_manifest_sha256": hashlib.sha256((OUTPUT / "manifest.json").read_bytes()).hexdigest(),
        "versions": dict(python=platform.python_version(), sklearn=sklearn.__version__,
                         pandas=pd.__version__, numpy=np.__version__, joblib=joblib.__version__,
                         pyarrow=pyarrow.__version__),
        "label_mapping": manifest["label_mapping"], "training_partitions": manifest["partitions"],
        "source_overlap": manifest["cross_split_fingerprints"],
        "family_notes": {"10": "CICIDS2017 expérimental", "4": "candidat capteurs, unités CICIDS2017"},
        "models": model_meta, "candidates": records, "test_results": evaluation,
        "class_weights": manifest["class_weights"], "sampling": manifest["strategies"]["C"],
        "preprocessing_medians": median,
    })
    print(f"Jour 3 terminé : {run}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=RUN, help="Nouveau dossier d’artefacts")
    evaluate(parser.parse_args().output)
