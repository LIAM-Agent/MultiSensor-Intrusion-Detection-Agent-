"""Contrat des incidents et des preuves conservées pour le SOC."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from agents.detector import Abstention, ModelScore
from sensors.events import NetworkEvent


@dataclass(frozen=True)
class Signal:
    signal_id: str
    origin: Literal["suricata", "zeek_behavior", "random_forest", "isolation_forest"]
    model: str | None = None
    observation: str | None = None


@dataclass(frozen=True)
class Evidence:
    event: NetworkEvent
    signals: tuple[Signal, ...]
    predictions: tuple[ModelScore, ...]
    abstention: Abstention | None


@dataclass(frozen=True)
class Incident:
    incident_id: str
    capture_id: str
    timestamp_start: datetime | None
    timestamp_end: datetime | None
    timestamp_precision: str | None
    clock_domain: Literal["utc", "local"] | None
    source_ip: str | None
    destination_ip: str | None
    protocols: tuple[str, ...]
    source_ports: tuple[int, ...]
    destination_ports: tuple[int, ...]
    event_ids: tuple[str, ...]
    signal_ids: tuple[str, ...]
    sensors: tuple[str, ...]
    models: tuple[str, ...]
    suricata_signatures: tuple[str, ...]
    alert_count: int
    priority: Literal["low", "medium", "high"]
    priority_reasons: tuple[str, ...]
    grouping_reasons: tuple[str, ...]
    temporal_match: Literal["certain_within_window", "possible_only", "not_established"]
    data_quality: tuple[str, ...]
    validation_status: Literal["unverified"]
    limitations: tuple[str, ...]
    evidence: tuple[Evidence, ...]
    closure_reason: str
