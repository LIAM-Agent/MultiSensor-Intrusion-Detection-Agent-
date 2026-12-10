"""Auditer les EVE et échantillonner les diagnostics par numéro de paquet."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import subprocess

from sensors.diagnostics import alert_class


FIELDS = ("frame.number", "frame.time_epoch", "frame.len", "frame.cap_len",
          "ip.src", "ip.dst", "ip.checksum.status", "tcp.checksum",
          "tcp.checksum_calculated", "tcp.checksum.status", "tcp.checksum.partial",
          "tcp.srcport", "tcp.dstport")


def scan(eve):
    alerts, kinds, references, checksums, flows = Counter(), Counter(), {}, set(), {}
    with eve.open(encoding="utf-8") as source:
        for event in map(json.loads, source):
            kind = event["event_type"]
            kinds[kind] += 1
            if kind == "flow":
                flow = event.get("flow", {})
                key = (event.get("src_ip"), event.get("src_port"), event.get("dest_ip"),
                       event.get("dest_port"), event.get("proto"), flow.get("start"))
                profile = tuple(flow.get(field) for field in (
                    "end", "pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient"))
                flows.setdefault(key, []).append(profile)
            if kind != "alert":
                continue
            alert = event.get("alert") or {}
            label = alert_class(alert)
            alerts[(alert.get("gid"), alert.get("signature_id"), alert.get("rev"),
                    alert.get("signature"), alert.get("category"), alert.get("severity"), label,
                    event.get("pkt_src"))] += 1
            number = event.get("pcap_cnt")
            if label == "checksum_diagnostic" and type(number) is int:
                checksums.add(number)
                if alert.get("signature_id") == 2200074:
                    references[number] = (event["timestamp"], event.get("src_ip"), event.get("dest_ip"),
                                          event.get("src_port"), event.get("dest_port"))
    return alerts, kinds, references, checksums, flows


def write_distribution(directory, label, alerts):
    with (directory / (label + "-signatures.csv")).open("x", newline="", encoding="utf-8") as target:
        writer = csv.writer(target)
        writer.writerow(("gid","sid","rev","signature","category","severity","classification","packet_source","count"))
        for key, count in alerts.most_common():
            writer.writerow((*key, count))
    counts = Counter()
    for key, count in alerts.items():
        counts[key[6]] += count
    return dict(counts)


def flow_delta(left, right):
    shared = set(left) & set(right)
    unique = [key for key in shared if len(left[key]) == len(right[key]) == 1]
    return dict(keys_a=len(left), keys_c=len(right), shared_keys=len(shared),
                a_only_keys=len(left)-len(shared), c_only_keys=len(right)-len(shared),
                ambiguous_shared=len(shared)-len(unique), shared_unique=len(unique),
                identical_end_and_counters=sum(left[key] == right[key] for key in unique),
                changed_end_and_counters=sum(left[key] != right[key] for key in unique))


def packet_sample(capture, references, all_checksums, directory):
    registry = subprocess.run(["tshark","-G","fields"], capture_output=True, check=True,
                              text=True, encoding="utf-8", errors="replace").stdout
    supported = {row.split("\t")[2] for row in registry.splitlines()
                 if row.startswith("F\t") and len(row.split("\t")) > 2}
    fields = [field for field in FIELDS if field in supported]
    if "tcp.checksum.status" not in fields:
        raise RuntimeError("État du checksum TCP indisponible dans TShark.")
    population = sorted(references)
    # Échantillon systématique sur l'étendue des numéros de paquet.
    n = min(128, len(population))
    chosen = {population[index * len(population) // n] for index in range(n)}
    baseline_control = [index for index in range(1, max(population, default=1) + 1, 101)
                        if index not in all_checksums]
    m = min(256, len(baseline_control))
    control = {baseline_control[index * len(baseline_control) // m] for index in range(m)}
    selected = chosen | control
    if not selected:
        raise ValueError("Aucun paquet joignable pour le diagnostic.")
    display = "frame.number in {" + ", ".join(map(str, sorted(selected))) + "}"
    command = ["tshark", "-n", "-r", str(capture), "-o", "tcp.check_checksum:TRUE",
               "-o", "ip.check_checksum:TRUE", "-Y", display, "-T", "fields",
               "-E", "header=y", "-E", "occurrence=f"]
    for field in fields:
        command += ["-e", field]
    counted, join = Counter(), Counter()
    with (directory / "packet-sample.tsv").open("x", newline="", encoding="utf-8") as output:
        subprocess.run(command, stdout=output, check=True)
    with (directory / "packet-sample.tsv").open(encoding="utf-8", newline="") as output:
        for row in csv.DictReader(output, delimiter="\t"):
            number = int(row["frame.number"])
            group = "sid_2200074" if number in chosen else "systematic_control"
            tcp = row["tcp.checksum.status"] or "unavailable"
            partial = bool(row.get("tcp.checksum.partial"))
            truncated = int(row["frame.cap_len"]) < int(row["frame.len"])
            counted[(group, tcp, partial, truncated)] += 1
            if number in chosen:
                stamp, src, dst, sport, dport = references[number]
                delta = datetime.fromisoformat(stamp) - datetime(1970,1,1,tzinfo=timezone.utc)
                eve_seconds = Decimal(delta.days*86400+delta.seconds) + Decimal(delta.microseconds)/1000000
                same = (abs(eve_seconds - Decimal(row["frame.time_epoch"])) <= Decimal("0.000001")
                        and (src,dst,str(sport),str(dport)) ==
                        (row["ip.src"],row["ip.dst"],row["tcp.srcport"],row["tcp.dstport"]))
                join["verified" if same else "mismatch"] += 1
    return dict(fields=fields, available_packets_sid=len(population),
                selected_sid=len(chosen), selected_control=len(control), join=dict(join),
                sample=[dict(group=g, tcp_status=s, partial=p, truncated=t, count=c)
                        for (g,s,p,t),c in sorted(counted.items())])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--variant", type=Path)
    parser.add_argument("--skip-tshark", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    manifest = json.loads((args.baseline / "replay.json").read_text())
    a, a_types, refs, checksums, a_flows = scan(args.baseline / "suricata/eve.json")
    result = dict(capture_sha256=manifest["capture_sha256"], A_events=dict(a_types),
                  A_classes=write_distribution(args.out,"A",a))
    if args.variant:
        c, c_types, _, _, c_flows = scan(args.variant / "eve.json")
        result.update(C_events=dict(c_types), C_classes=write_distribution(args.out,"C",c),
                      flow_comparison=flow_delta(a_flows,c_flows))
    if not args.skip_tshark:
        result["tshark"] = packet_sample(Path(manifest["capture_used"]),refs,checksums,args.out)
    with (args.out/"audit.json").open("x",encoding="utf-8") as stream:
        json.dump(result,stream,indent=2,ensure_ascii=False)
        stream.write("\n")
    print(json.dumps(result,ensure_ascii=False))


if __name__ == "__main__":
    main()
