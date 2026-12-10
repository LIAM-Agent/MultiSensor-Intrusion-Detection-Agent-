"""Vérifier les écarts des flux et la joignabilité des métadonnées CIC sans labels."""

import argparse
from collections import Counter, defaultdict
from datetime import timezone
import json
from pathlib import Path
import sqlite3

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pyarrow.parquet as pq

from agents.correlator import flow_key
from config import Settings
from sensors.context import ZeekContext, key_and_time
from sensors.normalize import normalize, packet_rate
from sensors.readers import Source, batches, records


def matched_flows(directory, capture):
    with sqlite3.connect(":memory:") as database:
        lookup = ZeekContext(database)
        zeek = Source("zeek", directory / "zeek/conn.log", capture)
        for batch in batches(records(zeek), 512):
            lookup.add_batch([event for r in batch if (event := normalize(r)[0]) is not None])
        source = Source("suricata", directory / "suricata/eve.json", capture)
        for record in records(source):
            if record.value is None or record.value.get("event_type") != "flow":
                continue
            event, _ = normalize(record)
            identity = key_and_time(event)
            if identity is None:
                continue
            key, clock = identity
            if clock.first != clock.last:
                continue
            hits = lookup.candidates(
                "SELECT event FROM connections WHERE key=? AND start_us BETWEEN ? AND ? LIMIT 2",
                (key,clock.first-1000,clock.first+1000),
            )
            if len(hits) == 1 and (event.source_ip,event.source_port) == (hits[0].source_ip,hits[0].source_port):
                yield event, hits[0]


def cic_metadata(keys, directory):
    metadata = defaultdict(list)
    columns = ("source_ip","source_port","destination_ip","destination_port","protocol",
               "timestamp","timestamp_local_candidate","source_row")
    path = directory / "processed/cicids2017/correlation/Wednesday-workingHours.pcap_ISCX.parquet"
    protocols = {6:"tcp",17:"udp"}
    with pq.ParquetFile(path) as parquet:
        for batch in parquet.iter_batches(columns=columns, batch_size=8192):
            for row in batch.to_pylist():
                protocol = protocols.get(row["protocol"])
                endpoints = ((row["source_ip"], row["source_port"]), (row["destination_ip"], row["destination_port"]))
                if protocol and all(ip is not None and port is not None for ip,port in endpoints):
                    key = protocol, tuple(sorted(endpoints))
                    if key in keys:
                        metadata[key].append(row)
    return metadata


def bounds(row, offset_seconds):
    timestamp = row["timestamp_local_candidate"]
    raw = row["timestamp"]
    if timestamp is None or not isinstance(raw, str):
        return None
    seconds = timestamp.replace(tzinfo=timezone.utc).timestamp() - offset_seconds
    minute = raw.count(":") == 1
    return seconds, seconds + (60 if minute else 1), minute


def hypotheses(events, metadata):
    result = {}
    for offset in (0, -3 * 3600):
        counts = Counter()
        inverse = Counter()
        for event in events:
            stamp = event.timestamp_start.timestamp()
            rows = metadata.get(flow_key(event), ())
            counts["tuple_found" if rows else "tuple_not_found"] += 1
            candidates = [(row, interval) for row in rows
                          if (interval := bounds(row,offset)) and interval[0] <= stamp < interval[1]]
            if not candidates:
                counts["none"] += 1
            elif len(candidates) > 1:
                counts["ambiguous"] += 1
            else:
                (row, interval), = candidates
                counts["unique_candidate"] += 1
                counts["unique_minute_precision"] += interval[2]
                counts["unique_same_direction"] += ((event.source_ip,event.source_port) ==
                                                     (row["source_ip"],row["source_port"]))
                inverse[row["source_row"]] += 1
        counts["unique_candidates_reused_csv_rows"] = sum(n for n in inverse.values() if n > 1)
        counts["distinct_unique_csv_rows"] = len(inverse)
        result[str(offset // 3600)] = dict(counts)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    capture = json.loads((args.baseline/"replay.json").read_text())["capture_sha256"]
    events, differences, tolerance = [], defaultdict(list), Counter()
    for event, zeek in matched_flows(args.baseline, capture):
        events.append(event)
        for name in ("flow_duration_us", "forward_packets", "backward_packets", "packet_rate"):
            if name == "packet_rate":
                a,b = (packet_rate(item.flow_duration_us,item.forward_packets,item.backward_packets)
                       for item in (event,zeek))
            else:
                a,b = getattr(event,name),getattr(zeek,name)
            if a is None or b is None:
                continue
            differences[name].append(a-b)
            if name == "flow_duration_us":
                tolerance["duration_le_1_us"] += abs(a-b) <= 1
    fig, axes = plt.subplots(2,2, figsize=(10,7))
    results = {}
    labels = {"flow_duration_us":"Durée (µs)", "forward_packets":"Paquets aller",
              "backward_packets":"Paquets retour", "packet_rate":"Débit (paquets/s)"}
    for (name, values), ax in zip(differences.items(), axes.flat, strict=True):
        diff = np.asarray(values)
        absolute = np.sort(np.abs(diff))
        count = len(absolute)
        results[name] = dict(pairs=count, missing=len(events)-count, equal=int((diff==0).sum()),
                             equal_percent=float(100*(diff==0).mean()),
                             absolute_p50=float(np.median(absolute)),
                             absolute_p90=float(np.quantile(absolute,.9)),
                             absolute_p99=float(np.quantile(absolute,.99)),
                             absolute_max=float(absolute[-1]), signed_p50=float(np.median(diff)))
        ax.step(absolute,np.arange(1,count+1)/count,where="post")
        ax.set_xscale("symlog",linthresh=.1)
        ax.set_title(labels[name])
        ax.set_xlabel("Écart absolu")
        ax.set_ylabel("Fraction cumulée")
        ax.grid(alpha=.2)
    fig.suptitle("Écarts Zeek–Suricata sur les flux orientés et associés")
    fig.tight_layout()
    fig.savefig(args.output/"ecarts-ml.png",dpi=155)
    metadata = cic_metadata({flow_key(event) for event in events}, Settings.from_env().data_dir)
    payload = dict(aligned_pairs=len(events), features=results, tolerance=dict(tolerance),
                   cic_clock_hypotheses=hypotheses(events,metadata))
    with (args.output/"ecarts-ml.json").open("x",encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2)
        stream.write("\n")
    print(json.dumps(payload))


if __name__ == "__main__":
    main()
