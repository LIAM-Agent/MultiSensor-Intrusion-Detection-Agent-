"""Distinguer disponibilité numérique et équivalence de mesure."""

from dataclasses import dataclass
from math import isfinite
from typing import Literal

from preprocessing import CIC_FEATURES
from sensors.events import NetworkEvent
from sensors.normalize import packet_rate


FEATURE_ORDER = {
    10: tuple(CIC_FEATURES),
    4: ("flow_duration", "total_fwd_packets", "total_backward_packets", "flow_packets_s"),
}
UNITS = dict(zip(CIC_FEATURES, ("µs", "paquets", "paquets", "octets", "octets",
                               "octets/s", "paquets/s", "µs", "octets", "nombre")))
# IntrusionPredictor remet la matrice à l'estimateur en float32.
MAX_MODEL_VALUE = float.fromhex("0x1.fffffep127")


@dataclass(frozen=True)
class Compatibility:
    status: Literal["confirmed", "potential", "unvalidated", "insufficient"]
    reason: str | None = None
    values: tuple[float, ...] | None = None


def assess(event: NetworkEvent, family: int) -> Compatibility:
    if event.event_type != "flow":
        return Compatibility("unvalidated", "native_alert_without_ml_inference")
    if event.sensor != "cicids2017":
        candidate = packet_rate(event.flow_duration_us, event.forward_packets, event.backward_packets)
        if candidate is None:
            return Compatibility("insufficient", "sensor_duration_or_counts_unavailable")
        if family == 4:
            # Le calcul est possible dans la convention du capteur uniquement.
            return Compatibility("potential", "sensor_feature_equivalence_unvalidated")
        return Compatibility("unvalidated", "sensor_ten_feature_schema_unvalidated")

    if event.flow_duration_us == 0:
        return Compatibility("insufficient", "zero_flow_duration")
    missing = [
        key for key in FEATURE_ORDER[family]
        if key not in event.features or not isfinite(event.features[key])
        or not 0 <= event.features[key] <= MAX_MODEL_VALUE
    ]
    if missing:
        return Compatibility("insufficient", "missing_or_invalid_features:" + ",".join(missing))
    return Compatibility("confirmed", values=tuple(event.features[key] for key in FEATURE_ORDER[family]))
