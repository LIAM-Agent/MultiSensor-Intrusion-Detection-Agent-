"""Compiler les variations mesurées et produire les graphiques du jour 7."""

from collections import Counter
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sensors.diagnostics import reduction


ROOT = Path("reports/output/jour7")
DAY6 = Path("reports/output/jour6")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def pilot_baseline():
    metrics = load(DAY6 / "soc-pilote/metrics.json")
    audit = load(ROOT / "audit-pilote-verified/audit.json")
    alert_metrics = metrics["suricata"]
    before = alert_metrics["native_alerts"]
    non_checksum = before - audit["A_classes"]["checksum_diagnostic"]
    considered = 0
    mixed = 0
    proofs = 0
    with (ROOT / "audit-pilote-verified/A-signatures.csv").open(encoding="utf-8") as source:
        signatures = {row["signature"] for row in csv.DictReader(source)
                      if row["classification"] == "checksum_diagnostic"}
    with (DAY6 / "soc-pilote/incidents.json").open(encoding="utf-8") as stream:
        stream.readline()
        for line in stream:
            if line.strip() == "]}":
                break
            item = json.loads(line.strip().removesuffix(","))
            existing = set(item["suricata_signatures"])
            considered += not existing or bool(existing - signatures)
            mixed += bool(existing & signatures and existing - signatures)
            proofs += len(item["evidence"])
    return dict(alerts=before, incidents=alert_metrics["incidents"], closures=alert_metrics["incident_closures"],
                reduction_percent=alert_metrics["alert_reduction_percent"], non_checksum_alerts=non_checksum,
                non_checksum_incidents=considered, non_checksum_reduction_percent=reduction(non_checksum, considered),
                elapsed_seconds=metrics["elapsed_seconds"], peak_rss_mib=None,
                risk_and_retention={"context_incidents":alert_metrics["multi_sensor_incidents"],
                                    "native_proofs":alert_metrics["correlation"]["unique_alerts"],
                                    "evidence":proofs,"mixed_checksum_incidents":mixed},
                raw_alert_classes=audit["A_classes"], timing_scope="archive_jour6_avec_rapports_SOC")


def plot_distributions():
    fig, axes = plt.subplots(2, 3, figsize=(16,9))
    for label, row in zip(("pilote","dev"), axes, strict=True):
        with (ROOT/f"audit-{label}-verified"/"A-signatures.csv").open(encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        for key, title, axis in zip(("signature", "category", "severity"),
                                    ("Signatures", "Catégories", "Gravités"), row, strict=True):
            counts = Counter()
            for item in rows:
                counts[item[key] or "Absente"] += int(item["count"])
            ordered = counts.most_common(7)[::-1]
            names = [name[:38]+("…" if len(name)>38 else "") for name,_ in ordered]
            axis.barh(names,[v for _,v in ordered], color="#2b658b")
            axis.set_xscale("log")
            axis.set_title(f"{title} · {label}")
            axis.set_xlabel("Alertes (échelle logarithmique)")
            axis.tick_params(axis="y",labelsize=8)
    fig.tight_layout()
    fig.savefig(ROOT/"distributions-alertes.png", dpi=155)


def plot_capacity(items):
    figure, axes = plt.subplots(1,3,figsize=(12,4))
    limits = [item["max_evidence"] for item in items]
    values = [
        ("Clôtures à la limite", [item["closures"].get("evidence_limit",0) for item in items]),
        ("Incidents à plusieurs quintuplets", [item["risk_and_retention"].get("multiple_five_tuple_incidents",0)
                                               for item in items]),
        ("RSS de pointe (Mio)", [item["peak_rss_mib"] for item in items]),
    ]
    for axis,(label, data) in zip(axes,values,strict=True):
        axis.plot(limits,data,marker="o",color="#2b658b")
        axis.set_xticks(limits)
        axis.set_title(label)
        axis.set_xlabel("Limite de preuves")
        axis.grid(alpha=.25)
    figure.tight_layout()
    figure.savefig(ROOT/"limites-preuves.png", dpi=155)


def main():
    pilot = {"A":pilot_baseline(),"B":load(ROOT/"pilote-b.json"),"C":load(ROOT/"pilote-c.json")}
    capacity = [load(ROOT/f"dev-{limit}.json") for limit in (64,128,256,512)]
    development = {"A":capacity[0],"B":load(ROOT/"dev-b.json"),"C":load(ROOT/"dev-c.json")}
    rows = [(phase, mode, item) for phase, selected in (("pilote",pilot),("dev",development))
            for mode,item in selected.items()]
    with (ROOT/"comparaison.csv").open("x",encoding="utf-8",newline="") as stream:
        cols=("alerts","incidents","reduction_percent","non_checksum_alerts","non_checksum_incidents",
              "non_checksum_reduction_percent","elapsed_seconds","peak_rss_mib")
        writer=csv.writer(stream)
        writer.writerow(("phase","mode",*cols,"context_incidents","native_proofs","evidence"))
        for phase, mode, item in rows:
            writer.writerow((phase,mode,*(item.get(k) for k in cols),
                             *(item["risk_and_retention"].get(k,0) for k in ("context_incidents","native_proofs","evidence"))))
    with (ROOT/"limites.csv").open("x",encoding="utf-8",newline="") as stream:
        writer=csv.writer(stream)
        writer.writerow(("limit","alerts","incidents","limit_closures","mixed_flow_incidents",
                         "mixed_signature_incidents","context_incidents","max_span_seconds",
                         "elapsed_seconds","peak_rss_mib","native_proofs"))
        for item in capacity:
            risk=item["risk_and_retention"]
            writer.writerow((item["max_evidence"],item["alerts"],item["incidents"],
                             item["closures"].get("evidence_limit",0),risk.get("multiple_five_tuple_incidents",0),
                             risk.get("multiple_signatures_incidents",0),risk.get("context_incidents",0),
                             item["max_span_seconds"],item["elapsed_seconds"],item["peak_rss_mib"],risk["native_proofs"]))
    with (ROOT/"synthese.json").open("x",encoding="utf-8") as stream:
        json.dump(dict(pilote=pilot,dev=development,capacities=capacity),stream,indent=2)
        stream.write("\n")
    plot_distributions()
    plot_capacity(capacity)


if __name__ == "__main__":
    main()
