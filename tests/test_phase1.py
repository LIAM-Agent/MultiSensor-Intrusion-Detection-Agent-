import importlib
import os
import unittest
from unittest.mock import patch

from config import Settings
from orchestration.graph import build_graph


class PhaseOneTests(unittest.TestCase):
    def test_dependency_imports(self):
        for module in (
            "numpy", "pandas", "sklearn", "joblib", "langgraph.graph",
            "elasticsearch", "streamlit", "dotenv", "jupyterlab",
        ):
            with self.subTest(module=module):
                importlib.import_module(module)

    def test_model_classes_import(self):
        from sklearn.ensemble import IsolationForest, RandomForestClassifier

        self.assertTrue(callable(IsolationForest))
        self.assertTrue(callable(RandomForestClassifier))

    def test_empty_graph_runs_in_order(self):
        with patch.dict(os.environ, {"CORRELATION_WINDOW_SECONDS": "60"}):
            settings = Settings.from_env()
        updates = list(build_graph().stream({"settings": settings}, stream_mode="updates"))
        self.assertEqual(
            updates,
            [
                {"collect": {"flows": []}},
                {"detect": {"alerts": []}},
                {"correlate": {"incidents": []}},
                {"report_soc": {"report": None}},
            ],
        )

    def test_invalid_window(self):
        with patch.dict(os.environ, {"CORRELATION_WINDOW_SECONDS": "0"}):
            with self.assertRaisesRegex(ValueError, "strictement positif"):
                Settings.from_env()
