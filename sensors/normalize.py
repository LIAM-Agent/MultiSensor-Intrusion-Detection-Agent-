"""Convertir les champs natifs et conserver leurs limites de mesure."""

import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from ipaddress import ip_address
from math import isfinite

from preprocessing import CIC_FEATURES
from sensors.events import NetworkEvent, Provenance


EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
PROTOCOL_NAMES = {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmpv6"}


def number(value, integer=False, maximum=None):
    if value is None or isinstance(value, bool):
        return None
    try:
        decimal = Decimal(str(value))
        if not decimal.is_finite() or decimal < 0 or (maximum is not None and decimal > maximum):
            return None
        if integer:
            if decimal != decimal.to_integral_value() or decimal > 2**64 - 1:
                return None
            return int(decimal)
        result = float(decimal)
        return result if isfinite(result) else None
    except (InvalidOperation, ValueError, OverflowError):
        return None


def as_text(value):
    if isinstance(value, str):
        return value.strip() or None
    if type(value) is int:
        return str(value)
    return None


def precision(value, digits):
    if not value:
        return None
    return "second" if digits == 0 else f"fractional_second_{digits}"


def protocol_name(value):
    text = as_text(value)
    return PROTOCOL_NAMES.get(text, text.lower()) if text else None


def clock(value, sensor):
    text = as_text(value)
    if text is None and sensor == "zeek" and isinstance(value, (float, Decimal)):
        text = str(value)
    if text is None:
        return None, None
    try:
        if sensor == "zeek":
            seconds = Decimal(text)
            if not seconds.is_finite() or abs(seconds) > 260_000_000_000:
                return None, None
            digits = max(0, -seconds.as_tuple().exponent)
            return EPOCH + timedelta(microseconds=int(seconds * 1_000_000)), precision(text, digits)
        if sensor == "cicids2017":
            parts = text.split()[-1].split(":")
            if len(parts) not in (2, 3):
                return None, None
            time_format = "%H:%M" if len(parts) == 2 else "%H:%M:%S"
            for date_format in ("%d/%m/%Y", "%d/%m/%y"):
                try:
                    return datetime.strptime(text, f"{date_format} {time_format}"), (
                        "minute" if len(parts) == 2 else "second"
                    )
                except ValueError:
                    continue
            return None, None
        match = re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d+))?(?:Z|[+-]\d{2}:?\d{2})", text)
        if not match:
            return None, None
        return datetime.fromisoformat(text).astimezone(timezone.utc), precision(text, len(match[1] or ""))
    except (ValueError, OverflowError, InvalidOperation):
        return None, None


def packet_rate(duration_us, forward, backward):
    if duration_us is None or duration_us <= 0 or forward is None or backward is None:
        return None
    try:
        rate = (forward + backward) * 1_000_000 / duration_us
        return rate if isfinite(rate) else None
    except OverflowError:
        return None


def normalize(record):
    """Retourner un événement partiel ou un motif de rejet structurel."""
    if record.issue:
        return None, record.issue
    row = record.value
    source = record.source
    sensor = source.sensor
    quality = []

    def read(data, key, convert):
        raw = data.get(key)
        if raw is None or raw == "":
            quality.append(f"missing:{key}")
            return None
        result = convert(raw)
        if result is None:
            quality.append(f"invalid:{key}")
        return result

    def timestamp(data, key):
        result, resolution = clock(data.get(key), sensor)
        if result is None:
            status = "missing" if data.get(key) in (None, "") else "invalid"
            quality.append(f"{status}:{key}")
        elif resolution.startswith("fractional_second_") and int(resolution.rsplit("_", 1)[1]) > 6:
            quality.append(f"submicrosecond_truncated:{key}")
        return result, resolution

    def address(value):
        try:
            return str(ip_address(value)) if isinstance(value, str) else None
        except ValueError:
            return None

    end = observed = observed_precision = signature = severity = None
    raw_flow_start = raw_flow_end = None
    metadata_path = None
    features = {}
    event_type = "flow"
    if sensor == "cicids2017":
        native_key, time_key = "flow_id", "timestamp"
        start, resolution = timestamp(row, time_key)
        metadata = record.metadata
        if metadata is not None:
            # source_row désigne uniquement la ligne de GeneratedLabelledFlows.
            same_flow = all(as_text(row.get(key)) == as_text(metadata.get(key))
                            for key in (native_key, time_key))
            if same_flow and metadata.get("capture") == source.capture_id and metadata.get("source_row") == record.source_row:
                candidate = metadata.get("timestamp_local_candidate")
                if start is not None and isinstance(candidate, datetime) and candidate.tzinfo is None:
                    start = candidate
                metadata_path = record.metadata_path
            else:
                quality.append("day2_metadata_mismatch")
        quality.append("local_clock_without_timezone")
        if metadata_path is None:
            quality.append("day2_clock_candidate_unavailable")
        endpoints = ("source_ip", "destination_ip", "source_port", "destination_port", "protocol")
        counters = ("total_fwd_packets", "total_backward_packets",
                    "total_length_of_fwd_packets", "total_length_of_bwd_packets")
        duration = read(row, "flow_duration", number)
        counts = [read(row, key, lambda x: number(x, integer=True)) for key in counters]
        for key in CIC_FEATURES:
            value = read(row, key, number)
            if value is not None:
                features[key] = value
        for key, value in zip(counters, counts):
            if value is None:
                features.pop(key, None)
        if "flow_packets_s" not in features:
            rate = packet_rate(duration, *counts[:2])
            if rate is not None:
                features["flow_packets_s"] = rate
                quality.append("computed:flow_packets_s")
        # Une durée en µs ne rend pas un début à la minute plus précis.
    elif sensor == "zeek":
        native_key, time_key = "uid", "ts"
        if time_key not in row and native_key not in row:
            return None, "invalid_zeek_connection"
        start, resolution = timestamp(row, time_key)
        endpoints = ("id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p", "proto")
        counters = ("orig_pkts", "resp_pkts", "orig_bytes", "resp_bytes")
        seconds = read(row, "duration", number)
        duration = number(seconds * 1_000_000) if seconds is not None else None
        if seconds is not None and duration is None:
            quality.append("invalid:duration_us")
        counts = [read(row, key, lambda x: number(x, integer=True)) for key in counters]
        # Zeek exclut certains derniers paquets de sa durée. Pas de fin observée dérivée.
    else:
        native_key, time_key = "flow_id", "timestamp"
        event_type = row.get("event_type")
        if event_type not in ("alert", "flow"):
            return None, "unsupported_suricata_event"
        observed, observed_precision = timestamp(row, time_key)
        flow = row.get("flow")
        if not isinstance(flow, dict):
            if flow is not None:
                quality.append("invalid:flow")
            flow = {}
        start, resolution = timestamp(flow, "start")
        end, end_precision = timestamp(flow, "end")
        raw_flow_start, raw_flow_end = as_text(flow.get("start")), as_text(flow.get("end"))
        if end_precision:
            quality.append(f"flow_end_precision:{end_precision}")
        duration = None
        if start is not None and end is not None:
            if end >= start:
                duration = (end - start) / timedelta(microseconds=1)
            else:
                quality.append("invalid:flow_time_order")
                end = None
        endpoints = ("src_ip", "dest_ip", "src_port", "dest_port", "proto")
        counters = ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient")
        counts = [read(flow, key, lambda x: number(x, integer=True)) for key in counters]
        if event_type == "alert":
            alert = row.get("alert")
            if not isinstance(alert, dict):
                quality.append("missing_or_invalid:alert")
                alert = {}
            signature = read(alert, "signature", as_text)
            severity = read(alert, "severity", lambda x: number(x, integer=True))

    src_ip, dst_ip, src_port, dst_port, protocol = endpoints
    raw_time = row.get(time_key)
    native = read(row, native_key, as_text)
    provenance = Provenance(
        path=str(source.path), line=record.line, native_id=native, source_row=record.source_row,
        raw_timestamp=str(raw_time) if raw_time is not None else None, metadata_path=metadata_path,
        raw_flow_start=raw_flow_start, raw_flow_end=raw_flow_end,
    )
    event_key = repr((sensor, source.capture_id, str(source.path.resolve()), record.line))
    return NetworkEvent(
        event_id=sha256(event_key.encode("utf-8")).hexdigest(),
        capture_id=source.capture_id, sensor=sensor, event_type=event_type,
        provenance=provenance, timestamp_start=start, timestamp_end=end, timestamp_precision=resolution,
        source_ip=read(row, src_ip, address), destination_ip=read(row, dst_ip, address),
        source_port=read(row, src_port, lambda x: number(x, integer=True, maximum=65535)),
        destination_port=read(row, dst_port, lambda x: number(x, integer=True, maximum=65535)),
        protocol=read(row, protocol, protocol_name), flow_duration_us=duration,
        forward_packets=counts[0], backward_packets=counts[1],
        forward_bytes=counts[2], backward_bytes=counts[3],
        features=features, signature=signature, severity=severity,
        data_quality=tuple(dict.fromkeys(quality)), observed_at=observed,
        observed_at_precision=observed_precision,
    ), None
