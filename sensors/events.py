"""Contrat partagé pour les observations et leur provenance."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal


@dataclass(frozen=True)
class Provenance:
    path: str
    line: int
    native_id: str | None
    source_row: int | None = None
    raw_timestamp: str | None = None
    metadata_path: str | None = None
    raw_flow_start: str | None = None
    raw_flow_end: str | None = None


@dataclass(frozen=True)
class NetworkEvent:
    event_id: str
    capture_id: str
    sensor: Literal["cicids2017", "zeek", "suricata"]
    event_type: Literal["flow", "alert"]
    provenance: Provenance
    timestamp_start: datetime | None = None
    timestamp_end: datetime | None = None
    timestamp_precision: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    flow_duration_us: float | None = None
    forward_packets: int | None = None
    backward_packets: int | None = None
    forward_bytes: int | None = None
    backward_bytes: int | None = None
    features: dict[str, float] = field(default_factory=dict)
    signature: str | None = None
    severity: int | None = None
    data_quality: tuple[str, ...] = ()
    # Suricata alert.timestamp date l'alerte elle-même, même sans début de flux.
    observed_at: datetime | None = None
    observed_at_precision: str | None = None
