"""Comparer les capacités sur la tranche de développement du mercredi du jour 5."""

import json
import tracemalloc
from collections import Counter
from dataclasses import replace
from itertools import islice
from time import perf_counter

from agents.collector import collect_flows
from agents.correlator import CorrelationState, event_time
from agents.detector import detect_anomalies
from config import Settings
from sensors.readers import Source, batches, prepared_metadata, records


CAPTURE = "Wednesday-workingHours.pcap_ISCX"
OFFSET, LIMIT, BATCH_SIZE = 240_000, 8192, 512


def prepare(settings):
    original = settings.data_dir / "raw/cicids2017/GeneratedLabelledFlows" / f"{CAPTURE}.csv"
    parquet = settings.data_dir / "processed/cicids2017/correlation" / f"{CAPTURE}.parquet"
    metadata = prepared_metadata(parquet, original.name, LIMIT, start=OFFSET)
    source = Source("cicids2017", original, original.name)
    stream = (replace(record, metadata=metadata.get(record.source_row), metadata_path=str(parquet))
              for record in islice(records(source), OFFSET, OFFSET + LIMIT))
    prepared, inversions, before, timed = [], 0, None, 0
    for batch in batches(stream, BATCH_SIZE):
        collected = collect_flows({"records": batch})
        detected = detect_anomalies({**collected, "model_family": 10})
        prepared.append((collected["flows"], detected["alerts"],
                         detected["predictions"], detected["abstentions"]))
        for event in collected["flows"]:
            stamp = event_time(event)
            if stamp is not None:
                timed += 1
                inversions += int(before is not None and stamp.first < before)
                before = stamp.first
    return prepared, {"timed": timed, "adjacent_timestamp_inversions": inversions}


def replay(settings, prepared):
    state = CorrelationState(settings)
    sizes, counts, closures, matching = Counter(), Counter(), Counter(), Counter()
    peak_groups = 0
    started = perf_counter()
    for batch in [*prepared, ((), (), (), ())]:
        incidents, counters = state.process(*batch, finalize=not batch[0])
        counts.update(counters)
        peak_groups = max(peak_groups, len(state.groups))
        sizes.update(item.alert_count for item in incidents)
        closures.update(item.closure_reason for item in incidents)
        matching.update(reason for item in incidents for reason in item.grouping_reasons)
    return {
        "capacity": settings.correlation_max_groups,
        "elapsed_seconds": round(perf_counter() - started, 4),
        "incidents": sizes.total(),
        "closures": dict(closures),
        "alerts": counts["eligible_alerts"],
        "late_alerts": counts["late_alerts"],
        "reduction_percent": round(100 * (counts["eligible_alerts"] - sizes.total())
                                   / counts["eligible_alerts"], 4),
        "alerts_per_incident": dict(sorted(sizes.items())),
        "matching": dict(matching),
        "peak_groups_after_batch": peak_groups,
    }


def main():
    settings = replace(Settings.from_env(), correlation_window_seconds=60,
                       correlation_lateness_seconds=120)
    started = perf_counter()
    prepared, temporal = prepare(settings)
    preparation = round(perf_counter() - started, 3)
    results = []
    for capacity in (512, 1024, 2048, 4096, 8192):
        config = replace(settings, correlation_max_groups=capacity)
        result = replay(config, prepared)
        # Mesure Python séparée. Les événements et les scores sont déjà en mémoire.
        tracemalloc.start()
        try:
            measured = replay(config, prepared)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert result["incidents"] == measured["incidents"]
        result["python_peak_mib"] = round(peak / (1024 * 1024), 3)
        results.append(result)
    print(json.dumps({"capture": CAPTURE, "offset": OFFSET, "limit": LIMIT,
                      "preparation_seconds": preparation, "temporal": temporal,
                      "results": results}, indent=2))


if __name__ == "__main__":
    main()
