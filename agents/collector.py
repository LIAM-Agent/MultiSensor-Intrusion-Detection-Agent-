"""Normaliser un lot borné et compter les rejets structurels."""

from collections import Counter

from sensors.normalize import normalize


def collect_flows(state: dict) -> dict:
    if "records" not in state:
        return {"flows": []}
    events, rejected = [], Counter()
    for record in state["records"]:
        event, reason = normalize(record)
        if event is None:
            rejected[reason] += 1
        else:
            events.append(event)
    return {"records": [], "flows": events, "collection_rejections": dict(rejected)}
