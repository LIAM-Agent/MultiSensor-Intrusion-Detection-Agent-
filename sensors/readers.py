"""Lecture progressive des formats de capteur, sans import des labels."""

import csv
import json
import re
from dataclasses import dataclass
from decimal import Decimal
from itertools import islice
from pathlib import Path
from typing import Iterator, Literal

from preprocessing import CIC_FEATURES


Sensor = Literal["cicids2017", "zeek", "suricata"]
CIC_METADATA = {
    "source_ip", "destination_ip", "source_port", "destination_port",
    "protocol", "timestamp", "flow_id", "capture", "source_row",
    "timestamp_local_candidate",
}
CIC_COLUMNS = set(CIC_FEATURES) | CIC_METADATA


@dataclass(frozen=True)
class Source:
    sensor: Sensor
    path: Path
    capture_id: str
    encoding: str = "utf-8-sig"


@dataclass(frozen=True)
class Record:
    source: Source
    line: int
    value: dict | None = None
    source_row: int | None = None
    metadata: dict | None = None
    metadata_path: str | None = None
    issue: str | None = None


def read_cic(stream, source):
    header = next(csv.reader(islice(stream, 1), strict=True), [])
    names = [re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_") for name in header]
    selected = [(i, name) for i, name in enumerate(names) if name in CIC_COLUMNS]
    selected_names = {name for _, name in selected}
    if not {"flow_id", "timestamp", "flow_duration"} <= selected_names or len(selected) != len(selected_names):
        yield Record(source, 1, issue="invalid_cic_header")
        return
    row_index = 0
    # Les champs de l'export CIC sont sur une seule ligne. Une ligne CSV
    # abîmée ne doit pas absorber les lignes suivantes.
    for line, text in enumerate(stream, 2):
        if not text.strip():
            continue
        try:
            row = next(csv.reader([text], strict=True))
        except csv.Error:
            yield Record(source, line, issue="invalid_csv_record")
            row_index += 1
            continue
        if len(row) != len(names):
            yield Record(source, line, issue="invalid_csv_width")
        elif all(not value.strip() for value in row):
            yield Record(source, line, issue="empty_csv_record")
        else:
            yield Record(source, line, {name: row[i] for i, name in selected}, row_index)
        row_index += 1


def read_json(text, source, line):
    try:
        value = json.loads(text, parse_float=Decimal)
        if not isinstance(value, dict):
            raise ValueError("JSON object required")
    except ValueError:
        return Record(source, line, issue="invalid_json")
    return Record(source, line, value)


def read_log(stream, source):
    separator, unset, empty = "\t", "-", "(empty)"
    fields = None
    header_valid = True
    for line, text in enumerate(stream, 1):
        text = text.rstrip("\r\n")
        if not text.strip():
            continue
        if source.sensor == "suricata" or text.lstrip().startswith(("{", "[")):
            yield read_json(text, source, line)
        elif text.startswith("#separator "):
            token = text.split(" ", 1)[1]
            if re.fullmatch(r"\\x[0-9a-fA-F]{2}", token):
                separator = chr(int(token[2:], 16))
                fields = None
            else:
                fields = None
                yield Record(source, line, issue="invalid_zeek_separator")
        elif text.startswith("#"):
            name, _, value = text.partition(separator)
            if name == "#fields":
                fields = value.split(separator)
                header_valid = "ts" in fields and len(set(fields)) == len(fields)
            elif name == "#types":
                header_valid = bool(header_valid and fields and len(value.split(separator)) == len(fields))
            elif name == "#path" and value != "conn":
                yield Record(source, line, issue="not_zeek_conn_log")
                return
            elif name == "#unset_field":
                unset = value
            elif name == "#empty_field":
                empty = value
        else:
            values = text.split(separator)
            if not fields or not header_valid or len(values) != len(fields):
                yield Record(source, line, issue="invalid_zeek_row")
                continue
            yield Record(source, line, {
                key: None if value in (unset, empty) else value
                for key, value in zip(fields, values)
            })


def records(source: Source) -> Iterator[Record]:
    try:
        with source.path.open(encoding=source.encoding, newline="") as stream:
            parser = read_cic if source.sensor == "cicids2017" else read_log
            yield from parser(stream, source)
    except (OSError, UnicodeError, csv.Error) as exc:
        yield Record(source, 0, issue=f"read_error:{type(exc).__name__}")


def batches(stream, size):
    if size <= 0:
        raise ValueError("La taille du lot doit être positive.")
    while batch := list(islice(stream, size)):
        yield batch


def prepared_metadata(path, capture_id, limit, *, start=0):
    """Récupérer une tranche bornée du même export GeneratedLabelledFlows.

    Le Parquet est trié par temps, donc la sélection utilise source_row et capture.
    """
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    columns = sorted(CIC_METADATA)
    selected = {}
    with pq.ParquetFile(path) as parquet:
        for batch in parquet.iter_batches(columns=columns, batch_size=4096):
            indices = batch["source_row"]
            match = pc.and_(pc.equal(batch["capture"], capture_id),
                            pc.and_(pc.greater_equal(indices, start), pc.less(indices, start + limit)))
            for row in batch.filter(match).to_pylist():
                index = row["source_row"]
                if index in selected:
                    raise ValueError("Identifiant de ligne dupliqué dans les métadonnées.")
                selected[index] = row
            if len(selected) == limit:
                break
    return selected
