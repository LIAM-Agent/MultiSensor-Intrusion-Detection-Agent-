import json
import unittest

import joblib
import numpy as np
import pandas as pd

from preprocessing import CIC_FEATURES
from prepare_day2 import META, OUTPUT, correlation_metadata, encode_labels, split_for, undersample


class PreparationTests(unittest.TestCase):
    def require_prepared_data(self):
        manifest = OUTPUT / "manifest.json"
        if not manifest.is_file():
            self.skipTest("Partitions CICIDS2017 facultatives. Exécuter prepare_day2.py.")
        self.manifest = json.loads(manifest.read_text(encoding="utf-8"))
        self.order = self.manifest["feature_order"]

    def test_label_encoding(self):
        raw = pd.Series(["BENIGN", "Web Attack � XSS", "Web Attack – Sql Injection", "DoS Hulk"])
        category, target = encode_labels(raw)
        self.assertEqual(category.tolist(), ["BENIGN", "Web Attack – XSS",
                                             "Web Attack – Sql Injection", "DoS Hulk"])
        self.assertEqual(target.tolist(), [0, 1, 1, 1])
        self.assertEqual(raw.iloc[1], "Web Attack � XSS")
        with self.assertRaises(ValueError):
            encode_labels(pd.Series([None]))

    def test_feature_order_and_finiteness(self):
        self.require_prepared_data()
        transformer = joblib.load(OUTPUT / "preprocessing.joblib")
        self.assertEqual(self.order, CIC_FEATURES)
        self.assertEqual(self.order, [name.removeprefix("numeric__")
                                      for name in transformer.get_feature_names_out()])
        self.assertEqual(self.manifest["preprocessing"]["fit_split"], "train")
        for split in self.manifest["partitions"]:
            data = pd.read_parquet(OUTPUT / f"{split}.parquet")
            self.assertEqual(list(data.columns[:len(self.order)]), self.order)
            self.assertTrue(np.isfinite(data[self.order].to_numpy()).all(), split)

    def test_capture_separation_and_original_distribution(self):
        self.require_prepared_data()
        seen = set()
        for split, expected in self.manifest["partitions"].items():
            frame = pd.read_parquet(OUTPUT / f"{split}.parquet",
                                    columns=["capture", "source_row", "label_original", "target"])
            captures = set(frame.capture)
            self.assertFalse(seen & captures)
            seen.update(captures)
            self.assertTrue(all(split_for(capture) == split for capture in captures))
            self.assertFalse(frame.duplicated(["capture", "source_row"]).any())
            self.assertEqual(len(frame), expected["rows"])
            self.assertEqual(int(frame.target.sum()), expected["intrusion"])
            for capture, group in frame.groupby("capture"):
                source = self.manifest["captures"][capture]
                self.assertEqual(group.label_original.value_counts().to_dict(), source["raw_labels"])
                self.assertTrue(np.array_equal(group.source_row, np.arange(source["ml_rows"])))
        self.assertEqual(len(seen), 8)

    def test_correlation_preserves_source_values_and_temporal_order(self):
        self.require_prepared_data()
        example = pd.DataFrame([{name: "fixture" for name in META}] * 2)
        example["label"] = ["BENIGN", "DoS Hulk"]
        example["timestamp"] = ["7/7/2017 3:32", "7/7/2017 3:30"]
        events = correlation_metadata(example, "Friday-Afternoon.csv")
        self.assertEqual(events.source_row.tolist(), [1, 0])
        self.assertEqual(events.timestamp.tolist(), ["7/7/2017 3:30", "7/7/2017 3:32"])
        self.assertEqual(events.timestamp_local_candidate.dt.hour.tolist(), [15, 15])
        for capture, expected in self.manifest["captures"].items():
            path = OUTPUT / "correlation" / (capture.removesuffix(".csv") + ".parquet")
            data = pd.read_parquet(path)
            self.assertTrue(set(META) <= set(data.columns))
            self.assertEqual(len(data), expected["correlation_rows"])
            self.assertTrue(data.timestamp_local_candidate.dropna().is_monotonic_increasing)
            self.assertTrue(data.source_row.is_unique)
            categories, _ = encode_labels(data.label_original)
            source_categories, _ = encode_labels(pd.Series(list(expected["raw_labels"])))
            expected_counts = dict(zip(source_categories, expected["raw_labels"].values()))
            self.assertEqual(categories.value_counts().to_dict(), expected_counts)

    def test_sampling_reproducible_and_keeps_every_intrusion(self):
        self.require_prepared_data()
        train = pd.read_parquet(OUTPUT / "train.parquet", columns=["target", "label_category"])
        target = train.target.to_numpy()
        positives = np.flatnonzero(target == 1)
        for ratio, strategy in self.manifest["strategies"]["C"].items():
            indices = np.load(OUTPUT / strategy["indices"])
            self.assertTrue(np.array_equal(indices, undersample(target, float(ratio))))
            self.assertTrue(np.array_equal(indices[target[indices] == 1], positives))
            self.assertAlmostEqual(len(positives) / (len(indices)-len(positives)), float(ratio))
        normal = np.load(OUTPUT / "isolation_normal_indices.npy")
        self.assertTrue(np.array_equal(normal, np.flatnonzero(target == 0)))
        with self.assertRaises(ValueError):
            undersample(np.array([0, 0, 1, 1]), 0.5)
