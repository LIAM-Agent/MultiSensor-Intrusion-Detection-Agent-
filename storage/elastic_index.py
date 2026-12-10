"""Importer des lots SOC dans Elasticsearch avec des identifiants déterministes."""

import argparse
import base64
from collections import defaultdict
from datetime import datetime
import hashlib
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
from time import sleep
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler

from sensors.diagnostics import alert_class
from storage.incident_index import project, stable_id

KINDS = {"incidents": "incident_id", "preuves": "reference_id", "alertes": "proof_id"}
RETRY = {429, 502, 503, 504}
DAY7 = Path("reports/output/jour7/dev-128")
INCIDENT_MAPPING = Path(__file__).with_name("incident-index-v1.json")
NETWORK = dict(source_ip="ip", destination_ip="ip", protocols="keyword",
               signatures="keyword", severity="integer", sensors="keyword",
               capture_id="keyword", timestamp="date_nanos", ml_status="keyword")


class ElasticError(RuntimeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, url, password, ca=None, username="elastic"):
        target = urlsplit(url)
        if target.hostname not in {"localhost", "127.0.0.1"} or target.scheme not in {"http", "https"}:
            raise ElasticError("Une adresse locale HTTP(S) est requise.")
        self.url = url.rstrip("/")
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "kbn-xsrf": "jour8"}
        context = ssl.create_default_context(cafile=str(ca) if ca else None)
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))

    def request(self, method, path, payload=None, *, raw=False, missing=False):
        content_type = "application/json"
        if isinstance(payload, bytes):
            data, content_type = payload, "application/x-ndjson"
        else:
            data = json.dumps(payload).encode() if payload is not None else None
        request = Request(self.url + path, data, {**self.headers, "Content-Type": content_type}, method=method)
        for attempt in range(3):
            try:
                with self.opener.open(request, timeout=15) as response:
                    return response.read() if raw else json.load(response)
            except HTTPError as error:
                if error.code == 404 and missing:
                    return None
                detail = error.read().decode(errors="replace")
                if error.code not in RETRY or attempt == 2:
                    raise ElasticError(f"{method} {path} HTTP {error.code}: {detail}") from error
            except (OSError, HTTPException) as error:
                if attempt == 2:
                    raise ElasticError(f"{method} {path}: {error}") from error
            sleep(2 ** attempt)


def connect(*, kibana=False):
    try:
        values = dict(line.split("=", 1) for line in Path(".env.elastic").read_text().splitlines()
                      if line.strip() and not line.lstrip().startswith("#"))
        password = os.environ.get("ELASTIC_PASSWORD") or values.get("ELASTIC_PASSWORD")
    except FileNotFoundError:
        password = os.environ.get("ELASTIC_PASSWORD")
    if not password:
        raise ElasticError("ELASTIC_PASSWORD absent. Exécuter start-elastic.ps1.")
    if kibana:
        return Client("http://127.0.0.1:5601", password)
    url = os.environ.get("ELASTIC_URL", "https://127.0.0.1:9200")
    if urlsplit(url).scheme != "https":
        raise ElasticError("ELASTIC_URL doit utiliser HTTPS.")
    return Client(url, password,
                  os.environ.get("ELASTIC_CA", ".env.elastic-ca.crt"))


def properties(fields):
    return {field: {"type": kind} for field, kind in fields.items()}


def mappings():
    incident = json.loads(INCIDENT_MAPPING.read_text(encoding="utf-8"))["mappings"]
    incident["properties"].update(properties({**NETWORK, "dual_sensor": "boolean",
                                               "native_alert_count": "integer"}))
    proof = {"dynamic": "strict", "properties": properties({
        **NETWORK, "proof_id": "keyword", "reference_id": "keyword", "incident_id": "keyword", "sensor": "keyword",
        "path": "keyword", "line": "long", "log_sha256": "keyword", "native_id": "keyword",
        "event_type": "keyword", "classification": "keyword", "signal_count": "integer",
        "abstention": "keyword", "signature_id": "long", "gid": "integer",
        "category": "keyword", "revision": "integer", "priority": "keyword",
    })}
    return {"incidents": incident, "preuves": proof, "alertes": proof}


def aware_timestamp(text):
    if not text:
        return None
    parsed = datetime.fromisoformat(text)
    return parsed.isoformat() if parsed.utcoffset() is not None else None


def validate(document, fields):
    if not isinstance(document, dict) or document.keys() - fields.keys():
        raise ValueError(f"Document hors mapping: {document!r}")
    for field, value in document.items():
        spec = fields[field]
        if value is None:
            continue
        if "properties" in spec:
            validate(value, spec["properties"])
            continue
        for item in value if isinstance(value, list) else [value]:
            kind = spec["type"]
            expected = {"keyword": str, "date_nanos": str, "ip": str,
                        "long": int, "integer": int, "boolean": bool}[kind]
            if type(item) is not expected:
                raise ValueError(f"{field}: type {kind} attendu, reçu {item!r}")
            if kind == "ip":
                ipaddress.ip_address(item)
            if kind == "date_nanos" and not aware_timestamp(item):
                raise ValueError(f"{field}: fuseau horaire requis")
            if kind in {"integer", "long"}:
                bits = 32 if kind == "integer" else 64
                if not -(2 ** (bits - 1)) <= item < 2 ** (bits - 1):
                    raise ValueError(f"{field}: entier hors plage")


def ndjson(path):
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            try:
                yield json.loads(line)
            except ValueError as error:
                raise ValueError(f"{path}:{number}: {error}") from error


def read_alerts(proofs):
    wanted = defaultdict(dict)
    for proof in proofs:
        wanted[proof["path"]][proof["line"]] = proof
    alerts = {}
    for path, lines in wanted.items():
        with Path(path.replace("\\", "/")).open("rb") as stream:
            digest = hashlib.sha256()
            number = 0
            for number, raw in enumerate(stream, 1):
                digest.update(raw)
                proof = lines.get(number)
                if proof is None or proof["sensor"] != "suricata" or proof["event_type"] != "alert":
                    continue
                event = json.loads(raw)
                if event.get("event_type") != "alert":
                    raise ValueError(f"{path}:{number}: référence vers une alerte attendue")
                alert = event["alert"]
                classification = alert_class(alert)
                if proof["classification"] not in (None, classification):
                    raise ValueError(f"{path}:{number}: classification divergente")
                alerts[proof["proof_id"]] = {
                    "timestamp": aware_timestamp(event.get("timestamp")), "source_ip": event.get("src_ip"),
                    "destination_ip": event.get("dest_ip"), "protocols": event["proto"].lower() if event.get("proto") else None,
                    "signatures": alert.get("signature"), "severity": alert.get("severity"),
                    "classification": classification, "signature_id": alert.get("signature_id"),
                    "gid": alert.get("gid"), "category": alert.get("category"), "revision": alert.get("rev"),
                }
            if set(p["log_sha256"] for p in lines.values()) != {digest.hexdigest()} or max(lines) > number:
                raise ValueError(f"{path}: empreinte ou références invalides")
    return alerts


def project_dataset(incidents, proofs, proof_file):
    native = read_alerts(proofs)
    rows = {kind: [] for kind in KINDS}
    position = 0
    for incident in incidents:
        reference = incident["proofs_ref"]
        if reference["file"] != proof_file or reference["first_line"] != position + 1:
            raise ValueError("Le pointeur de preuve ne correspond pas à l'archive.")
        batch = proofs[position:position + reference["count"]]
        position += reference["count"]
        if len(batch) != reference["count"]:
            raise ValueError("Archive de preuves incomplète.")
        identifier = incident["incident_id"]
        capture = incident["capture_id"]
        signal_ids = []
        for proof in batch:
            expected = stable_id(capture, proof["sensor"], proof["log_sha256"], proof["line"])
            if proof["incident_id"] != identifier or proof["proof_id"] != expected:
                raise ValueError("Identifiant ou rattachement de preuve invalide.")
            if proof["signal_count"]:
                signal_ids.append(expected)
        if identifier != stable_id("incident-v1", capture, sorted(signal_ids)):
            raise ValueError("Identifiant d'incident invalide.")
        common = {field: incident[field] for field in ("capture_id", "sensors", "ml_status", "timestamp", "priority")}
        alerts = [native[p["proof_id"]] for p in batch if p["proof_id"] in native]
        network = {key: sorted({alert[key] for alert in alerts if alert[key] is not None})
                   for key in ("source_ip", "destination_ip", "protocols", "severity")}
        rows["incidents"].append({**incident, **network, "native_alert_count": len(alerts),
                                  "dual_sensor": {"suricata", "zeek"} <= set(incident["sensors"])})
        for proof in batch:
            row = {**common, "signatures": incident["signatures"], **proof,
                   "reference_id": stable_id("incident-proof-v1", identifier, proof["proof_id"])}
            alert = native.get(proof["proof_id"])
            if alert is not None:
                row.update(alert)
                rows["alertes"].append(row)
            rows["preuves"].append(row)
    if position != len(proofs):
        raise ValueError("Références de preuve orphelines.")
    return rows


def ensure_index(client, index, schema):
    current = client.request("GET", f"/{index}/_mapping", missing=True)
    if current is None:
        client.request("PUT", f"/{index}", {"settings": {"number_of_replicas": 0}, "mappings": schema})
    elif current[index]["mappings"] != schema:
        raise ElasticError(f"{index}: mapping existant différent du contrat.")


def bulk(client, index, id_field, batch):
    for attempt in range(3):
        payload = "".join(json.dumps({"index": {"_id": row[id_field]}}) + "\n"
                          + json.dumps(row, allow_nan=False) + "\n" for row in batch)
        result = client.request("POST", f"/{index}/_bulk", payload.encode())
        items = result.get("items", [])
        if len(items) != len(batch):
            raise ElasticError(f"{index}: réponse bulk incomplète.")
        failures = []
        transient = []
        for row, item in zip(batch, items):
            action = item["index"]
            if action.get("_id") != row[id_field]:
                raise ElasticError(f"{index}: identifiant inattendu dans la réponse bulk.")
            if action["status"] not in {200, 201}:
                failures.append(action)
                if action["status"] in RETRY:
                    transient.append(row)
        if not failures:
            return
        if len(failures) != len(transient) or attempt == 2:
            raise ElasticError(f"{index}: erreurs bulk: {json.dumps(failures, ensure_ascii=False)}")
        batch = transient
        sleep(2 ** attempt)


def validate_dataset(documents, schemas):
    for kind, id_field in KINDS.items():
        seen = set()
        for row in documents[kind]:
            validate(row, schemas[kind]["properties"])
            uid = row.get(id_field)
            if not isinstance(uid, str) or not re.fullmatch("[a-f0-9]{64}", uid) or uid in seen:
                raise ValueError(f"{kind}: identifiant invalide ou en double: {uid}")
            seen.add(uid)


def index_dataset(client, documents, prefix="ids-soc", batch_size=500):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,120}", prefix) or batch_size < 1:
        raise ValueError("Préfixe ou taille de lot invalide.")
    schemas = mappings()
    validate_dataset(documents, schemas)
    counts = {}
    for kind, id_field in KINDS.items():
        index = f"{prefix}-{kind}-v1"
        rows = documents[kind]
        ensure_index(client, index, schemas[kind])
        for start in range(0, len(rows), batch_size):
            bulk(client, index, id_field, rows[start:start + batch_size])
        client.request("POST", f"/{index}/_refresh")
        count = client.request("GET", f"/{index}/_count")["count"]
        if count != len(rows):
            raise ElasticError(f"{index}: {count} documents indexés, {len(rows)} attendus. Vérifier le préfixe.")
        counts[index] = count
    return counts


class PipelineExport:
    """Conserver un export réimportable après la fermeture des rapports SOC."""

    def __init__(self, source, directory):
        with source.path.open("rb") as stream:
            self.hashes = {source.sensor: hashlib.file_digest(stream, "sha256").hexdigest()}
        self.incidents = directory / "elastic.incidents.ndjson"
        self.proofs = directory / "elastic.proofs.ndjson"
        self.position = 1

    def append(self, incidents):
        if not incidents:
            return
        with self.incidents.open("a", encoding="utf-8") as output, self.proofs.open("a", encoding="utf-8") as proofs:
            for incident in incidents:
                document, references = project(
                    incident, self.hashes, {}, {"file": self.proofs.name, "first_line": self.position},
                )
                output.write(json.dumps(document) + "\n")
                proofs.writelines(json.dumps(proof) + "\n" for proof in references)
                self.position += len(references)

    def publish(self, prefix):
        try:
            self.incidents.touch(exist_ok=True)
            self.proofs.touch(exist_ok=True)
            documents = project_dataset(ndjson(self.incidents), list(ndjson(self.proofs)), self.proofs.name)
            return {"status": "indexed", "counts": index_dataset(connect(), documents, prefix)}
        except (ElasticError, OSError, ValueError) as error:
            return {"status": "failed", "error": str(error), "export": str(self.proofs.with_suffix("").with_suffix(""))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, default=DAY7)
    parser.add_argument("--prefix", default="ids-soc")
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    incident_file = args.export.with_suffix(".incidents.ndjson")
    proof_file = args.export.with_suffix(".proofs.ndjson")
    try:
        documents = project_dataset(ndjson(incident_file), list(ndjson(proof_file)), proof_file.name)
        if args.validate_only:
            validate_dataset(documents, mappings())
            print(json.dumps({kind: len(rows) for kind, rows in documents.items()}))
        else:
            print(json.dumps(index_dataset(connect(), documents, args.prefix)))
    except (ValueError, OSError, ElasticError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
