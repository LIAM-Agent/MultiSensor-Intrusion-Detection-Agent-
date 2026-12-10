"""Sondes locales. Les rapports Streamlit n’en dépendent pas."""

from concurrent.futures import ThreadPoolExecutor
import platform
import os
import socket
import subprocess
from urllib.parse import urlsplit

from config import PROJECT_ROOT
from frontend.services.catalog import MODELS, read_json
from frontend.services.jobs import wsl_prefix
from storage.elastic_index import ElasticError, connect


def binary(args):
    try:
        result = subprocess.run([*wsl_prefix(), *args], cwd=PROJECT_ROOT,
                                capture_output=True, text=True, errors="replace", timeout=5,
                                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        return (result.stdout or result.stderr).strip().splitlines()[0] if result.returncode == 0 else "Indisponible"
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return "Indisponible"


def elastic_state(kibana=False):
    try:
        port = 5601 if kibana else (urlsplit(os.environ.get("ELASTIC_URL", "https://127.0.0.1:9200")).port or 443)
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            pass
        client = connect(kibana=kibana)
        if kibana:
            data = client.request("GET", "/api/status")
            state = data["status"]["overall"]["level"]
        else:
            data = client.request("GET", "/")
            state = client.request("GET", "/_cluster/health")["status"]
        return f"{data['version']['number']} · {state}"
    except (OSError, ValueError, ElasticError, KeyError):
        return "Indisponible · port, authentification ou certificat à vérifier"


def model_state():
    files = {f"{model}_{family}.joblib" for model in ("rf", "if", "transformer") for family in (4, 10)}
    try:
        manifest = read_json(MODELS / "manifest.json")
        found = sum((MODELS / name).is_file() for name in files)
        registered = sum(key in manifest["models"] for key in ("rf_4", "rf_10", "if_4", "if_10"))
        return f"{found}/{len(files)} fichiers · {registered}/4 modèles déclarés"
    except (OSError, ValueError, KeyError):
        return "Manifeste indisponible"


def probes():
    with ThreadPoolExecutor(max_workers=4) as pool:
        zeek = pool.submit(binary, ["/opt/zeek/bin/zeek", "--version"])
        suricata = pool.submit(binary, ["suricata", "-V"])
        elastic = pool.submit(elastic_state)
        kibana = pool.submit(elastic_state, True)
        return {"Python": platform.python_version(), "Modèles": model_state(), "Zeek": zeek.result(),
                "Suricata": suricata.result(), "Elasticsearch": elastic.result(), "Kibana": kibana.result()}
