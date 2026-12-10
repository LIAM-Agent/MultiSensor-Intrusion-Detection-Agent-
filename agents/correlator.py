"""Corrélation bornée par capture, étendue temporelle et règles explicites."""

from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from hashlib import sha256
from typing import Literal

from agents.detector import AlertRef
from config import Settings
from orchestration.incidents import Evidence, Incident, Signal
from sensors.events import NetworkEvent


MICROSECONDS = 1_000_000
MAX_RECENT_SIGNALS = 8192
MAX_CLOCK_DOMAINS = 128
ClockKey = tuple[str, Literal["utc", "local"]]


@dataclass(frozen=True)
class TimeRange:
    clock: ClockKey
    observed: datetime
    precision: str
    first: int
    last: int


def event_time(event: NetworkEvent) -> TimeRange | None:
    """Représenter une minute comme un intervalle et garder sa valeur source."""
    value, precision = event.timestamp_start, event.timestamp_precision
    if event.event_type == "alert" and event.observed_at is not None:
        value, precision = event.observed_at, event.observed_at_precision
    if value is None or precision is None:
        return None
    if precision == "minute":
        width = 60 * MICROSECONDS
    elif precision == "second":
        width = MICROSECONDS
    elif precision.startswith("fractional_second_"):
        digits = precision.removeprefix("fractional_second_")
        if not digits.isdigit() or len(digits) > 3 or int(digits) < 1:
            return None
        width = 10 ** max(0, 6 - int(digits))
    else:
        return None
    domain = "utc" if value.utcoffset() is not None else "local"
    if domain == "utc":
        value = value.astimezone(timezone.utc)
    seconds = (value.toordinal() * 24 + value.hour) * 3600 + value.minute * 60 + value.second
    first = seconds * MICROSECONDS + value.microsecond
    return TimeRange((event.capture_id, domain), value, precision, first, first + width - 1)


def flow_key(event):
    fields = (event.source_ip, event.destination_ip, event.source_port,
              event.destination_port, event.protocol)
    if any(value is None for value in fields):
        return None
    source, destination, sport, dport, protocol = fields
    return protocol, tuple(sorted(((source, sport), (destination, dport))))


def lookup_keys(event, clock):
    """Index de présélection. Group.match vérifie ensuite les règles complètes."""
    key = flow_key(event)
    if key is not None:
        yield clock, "tuple", key
    if event.provenance.native_id:
        yield clock, "native", event.sensor, event.provenance.native_id
    if key is not None and event.sensor == "suricata" and event.signature:
        yield (clock, "service", event.signature, event.source_ip, event.destination_ip,
               event.protocol, event.destination_port)


def match_reason(anchor, event):
    """Un identifiant natif est local au capteur. Une activité requiert une signature commune."""
    original, candidate = flow_key(anchor), flow_key(event)
    if original is not None and original == candidate:
        return "same_bidirectional_five_tuple"
    native = anchor.provenance.native_id
    if ((original is None or candidate is None) and native and native == event.provenance.native_id
            and anchor.sensor == event.sensor
            and all(a is None or b is None or a == b for a, b in zip(
                (anchor.source_ip, anchor.destination_ip, anchor.source_port,
                 anchor.destination_port, anchor.protocol),
                (event.source_ip, event.destination_ip, event.source_port,
                 event.destination_port, event.protocol), strict=True))):
        return "same_sensor_native_flow_id"
    if (original is not None and candidate is not None and anchor.sensor == event.sensor == "suricata"
            and anchor.signature and anchor.signature == event.signature
            and (anchor.source_ip, anchor.destination_ip, anchor.destination_port, anchor.protocol)
            == (event.source_ip, event.destination_ip, event.destination_port, event.protocol)):
        return "same_signature_between_hosts_and_service"
    return None


@dataclass
class Group:
    evidence: list[Evidence]
    times: list[TimeRange]
    reasons: set[str] = field(default_factory=set)
    notes: set[str] = field(default_factory=set)

    def __post_init__(self):
        if self.times:
            self.first_min = min(t.first for t in self.times)
            self.first_max = max(t.first for t in self.times)
            self.last_min = min(t.last for t in self.times)
            self.last_max = max(t.last for t in self.times)

    def append(self, evidence, time):
        self.evidence.append(evidence)
        self.times.append(time)
        self.first_min = min(self.first_min, time.first)
        self.first_max = max(self.first_max, time.first)
        self.last_min = min(self.last_min, time.last)
        self.last_max = max(self.last_max, time.last)

    def match(self, event, time, window):
        if self.times[0].clock != time.clock:
            return None, False
        narrowest = max(self.first_max, time.first) - min(self.last_min, time.last)
        if narrowest > window:
            return None, False
        reasons = [match_reason(item.event, event) for item in self.evidence]
        if None in reasons:
            return None, False
        widest = max(self.last_max, time.last) - min(self.first_min, time.first)
        if widest <= window:
            reason = ("same_signature_between_hosts_and_service"
                      if "same_signature_between_hosts_and_service" in reasons else reasons[0])
            return reason, False
        return None, True


def priority_for(evidence):
    origins = {signal.origin for item in evidence for signal in item.signals}
    signatures = [item.event for item in evidence
                  if item.event.signature and any(signal.origin == "suricata" for signal in item.signals)]
    if any(event.severity == 1 for event in signatures):
        return "high", ("suricata_signature_severity_1",)
    if signatures and "zeek_behavior" in origins:
        return "high", ("signature_and_explicit_zeek_behavior",)
    if signatures:
        return "medium", ("suricata_signature_to_review",)
    if "random_forest" in origins:
        return "medium", ("random_forest_threshold_reached",)
    return "low", ("anomaly_or_unsigned_observation_to_review",)


def make_incident(group, closure):
    evidence = tuple(group.evidence)
    anchor = evidence[0].event
    signals = [signal for item in evidence for signal in item.signals]
    priority, priority_reasons = priority_for(evidence)
    signal_ids = tuple(sorted(signal.signal_id for signal in signals))
    identity = sha256(repr((anchor.capture_id, signal_ids)).encode()).hexdigest()
    notes = set(group.notes) | {"suspicion_requires_review"}
    if len(evidence) > 1:
        notes.add("flow_identity_is_a_rule_based_hypothesis")
    if any(t.precision == "minute" for t in group.times):
        notes.add("minute_precision_without_observed_seconds")
    if group.times and group.times[0].clock[1] == "local":
        notes.add("local_clock_without_validated_timezone")
    if any({p.decision for p in item.predictions} == {0, 1} for item in evidence):
        notes.add("model_decisions_disagree")
    if closure in {"capacity", "evidence_limit", "clock_capacity"}:
        notes.add("state_limit_may_split_related_alerts")

    times = sorted(group.times, key=lambda t: t.first)
    precisions = {t.precision for t in times}
    temporal_match = "not_established"
    if len(evidence) > 1:
        temporal_match = "certain_within_window"
    elif "possible_temporal_match_not_grouped" in notes:
        temporal_match = "possible_only"

    return Incident(
        incident_id=identity, capture_id=anchor.capture_id,
        timestamp_start=times[0].observed if times else None,
        timestamp_end=times[-1].observed if times else None,
        timestamp_precision=next(iter(precisions)) if len(precisions) == 1 else "mixed" if times else None,
        clock_domain=times[0].clock[1] if times else None,
        source_ip=anchor.source_ip, destination_ip=anchor.destination_ip,
        protocols=tuple(sorted({item.event.protocol for item in evidence if item.event.protocol})),
        source_ports=tuple(sorted({item.event.source_port for item in evidence if item.event.source_port is not None})),
        destination_ports=tuple(sorted({item.event.destination_port for item in evidence if item.event.destination_port is not None})),
        event_ids=tuple(item.event.event_id for item in evidence),
        signal_ids=signal_ids,
        sensors=tuple(sorted({item.event.sensor for item in evidence})),
        models=tuple(sorted({p.model for item in evidence for p in item.predictions}
                            | {signal.model for signal in signals if signal.model})),
        suricata_signatures=tuple(sorted({item.event.signature for item in evidence
                                         if item.event.sensor == "suricata" and item.event.signature})),
        alert_count=len(signals), priority=priority, priority_reasons=priority_reasons,
        grouping_reasons=tuple(sorted(group.reasons)) or ("isolated_signal",),
        temporal_match=temporal_match, data_quality=tuple(sorted(
            {flag for item in evidence for flag in item.event.data_quality}
        )), validation_status="unverified", limitations=tuple(sorted(notes)),
        evidence=evidence, closure_reason=closure,
    )


def resolve_signal(event, alert: AlertRef, predictions) -> Signal | None:
    if alert.model is not None:
        prediction = next((p for p in predictions if p.model == alert.model and p.decision == 1), None)
        if prediction is None or not alert.model.startswith(("rf_", "if_")):
            return None
        origin = "random_forest" if alert.model.startswith("rf_") else "isolation_forest"
    elif event.sensor == "suricata" and event.event_type == "alert":
        origin = "suricata"
    elif event.sensor == "zeek" and alert.observation:
        origin = "zeek_behavior"
    else:
        return None
    identity = sha256(repr((event.event_id, origin, alert.model, alert.observation)).encode()).hexdigest()
    return Signal(identity, origin, alert.model, alert.observation)


class CorrelationState:
    """Mémoire d'une exécution séquentielle, transmise entre invocations du graphe."""

    def __init__(self, settings: Settings):
        self.window = settings.correlation_window_seconds * MICROSECONDS
        self.lateness = settings.correlation_lateness_seconds * MICROSECONDS
        self.max_groups = settings.correlation_max_groups
        self.max_evidence = settings.correlation_max_evidence
        self.groups: dict[int, Group] = {}
        self.index: dict[tuple, set[int]] = defaultdict(set)
        self.open_events: dict[tuple[str, str], int] = {}
        self.next_group = 0
        self.clocks: OrderedDict[ClockKey, int] = OrderedDict()
        self.recent: OrderedDict[str, None] = OrderedDict()
        self.active_signals: set[str] = set()

    def advance(self, time, closed):
        previous = self.clocks.get(time.clock)
        if previous is None and len(self.clocks) >= MAX_CLOCK_DOMAINS:
            oldest, _ = self.clocks.popitem(last=False)
            self.close_matching(closed, "clock_capacity", lambda g: g.times[0].clock == oldest)
        self.clocks[time.clock] = time.first if previous is None else max(previous, time.first)
        self.clocks.move_to_end(time.clock)

    def close_matching(self, closed, reason, predicate):
        for group_id, group in list(self.groups.items()):
            if predicate(group):
                self.emit(group_id, reason, closed)

    def register_event(self, group_id, event, time):
        self.open_events[(event.capture_id, event.event_id)] = group_id
        for key in lookup_keys(event, time.clock):
            self.index[key].add(group_id)

    def emit(self, group_id, reason, closed):
        group = self.groups.pop(group_id)
        keys = set()
        for item in group.evidence:
            event = item.event
            del self.open_events[(event.capture_id, event.event_id)]
            keys.update(lookup_keys(event, group.times[0].clock))
        for key in keys:
            self.index[key].remove(group_id)
            if not self.index[key]:
                del self.index[key]
        incident = make_incident(group, reason)
        self.active_signals.difference_update(incident.signal_ids)
        closed.append(incident)

    def expired(self, group):
        first = group.times[0]
        watermark = self.clocks[first.clock] - self.lateness
        return group.last_min + self.window < watermark

    def accept(self, evidence, time, counts, closed):
        fresh = []
        for signal in evidence.signals:
            if signal.signal_id in self.recent or signal.signal_id in self.active_signals:
                counts["duplicates"] += 1
                if signal.signal_id in self.recent:
                    self.recent.move_to_end(signal.signal_id)
                continue
            self.recent[signal.signal_id] = None
            if len(self.recent) > MAX_RECENT_SIGNALS:
                self.recent.popitem(last=False)
            fresh.append(signal)
        if not fresh:
            return
        evidence = replace(evidence, signals=tuple(fresh))
        counts["unique_alerts"] += len(fresh)
        if time is None:
            group = Group([evidence], [], notes={"missing_or_unknown_time"})
            closed.append(make_incident(group, "unusable_time"))
            return
        event_key = evidence.event.capture_id, evidence.event.event_id
        existing_id = self.open_events.get(event_key)
        if existing_id is not None:
            group = self.groups[existing_id]
            for index, current in enumerate(group.evidence):
                if (current.event.capture_id, current.event.event_id) == (
                    evidence.event.capture_id, evidence.event.event_id
                ):
                    # Deux signaux d'une même observation ne nécessitent pas de rapprochement horaire.
                    group.evidence[index] = replace(
                        current, signals=current.signals + evidence.signals,
                        predictions=tuple(dict.fromkeys(current.predictions + evidence.predictions)),
                        abstention=current.abstention or evidence.abstention,
                    )
                    self.active_signals.update(signal.signal_id for signal in fresh)
                    return
        latest = self.clocks.get(time.clock)
        if latest is not None and time.last < latest - self.lateness:
            counts["late_alerts"] += len(fresh)
            group = Group([evidence], [time], notes={"arrived_after_watermark"})
            closed.append(make_incident(group, "late"))
            return

        possible = []
        candidates = {group_id for key in lookup_keys(evidence.event, time.clock)
                      for group_id in self.index.get(key, ())}
        for group_id in sorted(candidates):
            group = self.groups[group_id]
            reason, uncertain = group.match(evidence.event, time, self.window)
            if reason:
                group.append(evidence, time)
                group.reasons.add(reason)
                self.register_event(group_id, evidence.event, time)
                self.active_signals.update(signal.signal_id for signal in fresh)
                if len(group.evidence) >= self.max_evidence:
                    self.emit(group_id, "evidence_limit", closed)
                return
            if uncertain:
                possible.append(group)

        notes = set()
        if possible:
            notes.add("possible_temporal_match_not_grouped")
            for group in possible:
                group.notes.update(notes)
        self.next_group += 1
        self.groups[self.next_group] = Group([evidence], [time], notes=notes)
        self.register_event(self.next_group, evidence.event, time)
        self.active_signals.update(signal.signal_id for signal in fresh)
        if self.max_evidence == 1:
            self.emit(self.next_group, "evidence_limit", closed)
        elif len(self.groups) > self.max_groups:
            self.emit(next(iter(self.groups)), "capacity", closed)

    def process(self, events, alert_refs, predictions, abstentions, *, finalize):
        scores = defaultdict(list)
        for score in predictions:
            scores[score.event_id].append(score)
        abstained = {item.event_id: item for item in abstentions}
        refs = defaultdict(list)
        for ref in alert_refs:
            refs[ref.event_id].append(ref)
        counts = Counter(eligible_alerts=0, duplicates=0, unique_alerts=0, late_alerts=0)
        closed = []
        timed = []
        for event in events:
            time = event_time(event)
            signals = tuple(
                signal for ref in refs.get(event.event_id, ())
                if (signal := resolve_signal(event, ref, scores[event.event_id])) is not None
            )
            if signals:
                counts["eligible_alerts"] += len(signals)
                evidence = Evidence(event, signals, tuple(scores[event.event_id]), abstained.get(event.event_id))
                if time is None:
                    self.accept(evidence, None, counts, closed)
                else:
                    timed.append((time, evidence))
            elif time is not None:
                timed.append((time, None))

        # Trier localement. L'eau haute du lot précédent décide si un signal est tardif.
        timed.sort(key=lambda item: (item[0].clock, item[0].first))
        for time, evidence in timed:
            if evidence is not None:
                self.accept(evidence, time, counts, closed)
            self.advance(time, closed)
        self.close_matching(closed, "watermark", self.expired)
        if finalize:
            self.close_matching(closed, "end_of_input", lambda _: True)
            self.clocks.clear()
            self.recent.clear()
        return closed, dict(counts)


def correlate_events(state: dict) -> dict:
    engine = state.get("correlation_state")
    if engine is None and "collection_rejections" not in state:
        return {"incidents": []}
    standalone = engine is None
    if standalone:
        engine = CorrelationState(state.get("settings") or Settings.from_env())
    incidents, stats = engine.process(
        state.get("flows", ()), (*state.get("alerts", ()), *state.get("behavior_alerts", ())),
        state.get("predictions", ()), state.get("abstentions", ()),
        finalize=state.get("finalize_correlation", standalone),
    )
    return {"incidents": incidents, "correlation_stats": stats}
