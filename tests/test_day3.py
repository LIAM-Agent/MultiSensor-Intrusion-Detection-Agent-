import json
import unittest

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from intrusion_prediction import IntrusionPredictor
from train_day3 import OUTPUT, RUN, choose_threshold, metrics, scores


class DayThreeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((RUN / "manifest.json").read_text(encoding="utf-8"))
        cls.reference = json.loads((RUN / "reference_predictions.json").read_text(encoding="utf-8"))
    def prepared_test(self):
        path = OUTPUT / "test.parquet"
        if not path.is_file():
            self.skipTest("Partition de test CICIDS2017 facultative. Exécuter prepare_day2.py.")
        return pd.read_parquet(path)

    def test_artifact_roundtrip_and_thresholds(self):
        test = self.prepared_test()
        for name, expected in self.reference.items():
            with self.subTest(model=name):
                predictor = IntrusionPredictor(RUN, name)
                rows = test.iloc[expected["rows"]].loc[:, list(predictor.features)]
                result = predictor.predict(rows)
                self.assertTrue(np.array_equal(result.prediction, expected["predictions"]))
                self.assertTrue(np.allclose(result[predictor.score_name], expected["scores"],
                                            rtol=0, atol=1e-12))
                self.assertTrue(np.array_equal(result.prediction, result[predictor.score_name]
                                               >= predictor.threshold))

    def test_input_order_numeric_validation_and_imputation(self):
        test = self.prepared_test()
        for name in ("rf_10", "rf_4"):
            predictor = IntrusionPredictor(RUN, name)
            rows = test.iloc[:3].loc[:, list(predictor.features)].copy().astype(float)
            self.assertTrue(np.array_equal(predictor.transform(rows), rows.to_numpy(dtype=np.float32)))
            with self.assertRaises(ValueError):
                predictor.predict(rows.iloc[:, ::-1])
            with self.assertRaises(ValueError):
                predictor.predict(rows.iloc[:, :-1])
            with self.assertRaises(TypeError):
                predictor.predict(rows.astype(str))
            rows.iloc[0, 0] = np.inf
            rows.iloc[1, 1] = np.nan
            self.assertTrue(np.isfinite(predictor.transform(rows)).all())

    def test_binary_label_and_anomaly_direction(self):
        test = self.prepared_test()
        self.assertEqual(self.manifest["label_mapping"], {"BENIGN": 0, "other_observed_categories": 1})
        predictor = IntrusionPredictor(RUN, "if_4")
        rows = test.iloc[:40].loc[:, list(predictor.features)]
        matrix = predictor.transform(rows)
        self.assertTrue(np.array_equal(predictor.score(rows), -predictor.model.score_samples(matrix)))
        self.assertTrue(np.array_equal(predictor.model.predict(matrix) == -1,
                                       predictor.model.decision_function(matrix) < 0))

    def test_selection_respects_budget_and_is_reproducible(self):
        y = np.array([0, 0, 0, 1, 1, 1])
        score = np.array([.1, .2, .6, .4, .7, .9])
        self.assertEqual(choose_threshold(y, score), .7)
        self.assertEqual(metrics(y, score, .7)["fp"], 0)
        for name, record in self.manifest["models"].items():
            if name != "dummy_10":
                self.assertLessEqual(record["validation"]["fpr"],
                                     self.manifest["validation_fpr_budget"])
        for kind, estimator in (
            ("rf", RandomForestClassifier(n_estimators=5, random_state=42)),
            ("if", IsolationForest(n_estimators=5, random_state=42)),
        ):
            matrix = np.arange(24, dtype=np.float32).reshape(8, 3)
            target = np.array([0, 0, 0, 0, 1, 1, 1, 1])
            fitted = [estimator.__class__(**estimator.get_params()).fit(matrix, target)
                      for _ in range(2)]
            self.assertTrue(np.array_equal(*(scores(kind, model, matrix) for model in fitted)))
