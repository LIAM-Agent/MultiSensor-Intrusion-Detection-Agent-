"""Classification d'analyse des alertes natives EVE."""

import re


CHECKSUM_SIGNATURE = re.compile(r"SURICATA (?:IPv4|TCPv[46]|UDPv[46]|ICMPv[46]) invalid checksum",
                                re.IGNORECASE)


def alert_class(alert):
    """Identifier les diagnostics nommés du moteur, sans interpréter les autres comme des intrusions."""
    signature = alert.get("signature") or ""
    if alert.get("gid") == 1 and CHECKSUM_SIGNATURE.fullmatch(signature):
        return "checksum_diagnostic"
    if signature.startswith("SURICATA "):
        return "suricata_other"
    return "ids_other"


def reduction(before, after):
    if before < 0 or not 0 <= after <= before:
        raise ValueError("Les incidents doivent représenter un sous-ensemble des alertes de départ.")
    return None if before == 0 else 100 * (before - after) / before
