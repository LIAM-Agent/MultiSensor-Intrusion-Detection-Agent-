"""Extraire une fenêtre UTC d'un PCAP ou PCAPNG sans modifier les paquets."""

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path


NANO = 1_000_000_000
SHB = bytes.fromhex("0a0d0d0a")
FORMATS = {
    bytes.fromhex("d4c3b2a1"): ("<", 1000),
    bytes.fromhex("a1b2c3d4"): (">", 1000),
    bytes.fromhex("4d3cb2a1"): ("<", 1),
    bytes.fromhex("a1b23c4d"): (">", 1),
}


def utc(ticks):
    seconds, fraction = divmod(ticks, NANO)
    whole = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{whole}.{fraction:09d}Z"


def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Capture tronquée.")
    return data


def classic_records(stream, magic, metadata):
    endian, quantum = FORMATS[magic]
    body = read_exact(stream, 20)
    major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", body)
    if (major, minor) != (2, 4) or not 0 < snaplen <= 16 * 1024 * 1024:
        raise ValueError("Version PCAP ou longueur maximale de capture invalide.")
    metadata.update(format="pcap", interfaces=[{"link_type": linktype & 0xFFFF,
                                                "snaplen": snaplen, "timestamp_quantum_ns": quantum}])
    yield magic + body, None, True
    packet_header = struct.Struct(endian + "IIII")
    while record := stream.read(packet_header.size):
        if len(record) != packet_header.size:
            raise ValueError("En-tête de paquet tronqué.")
        seconds, fraction, captured, wire = packet_header.unpack(record)
        if fraction * quantum >= NANO or captured > snaplen or captured > wire:
            raise ValueError("Métadonnées de paquet PCAP invalides.")
        yield record + read_exact(stream, captured), seconds * NANO + fraction * quantum, True


def interface_options(raw, endian):
    quantum, offset = 1000, 0
    index = 0
    while index < len(raw):
        if index + 4 > len(raw):
            raise ValueError("Option d'interface PCAPNG tronquée.")
        code, length = struct.unpack_from(endian + "HH", raw, index)
        index += 4
        end = index + ((length + 3) & ~3)
        if end > len(raw):
            raise ValueError("Option d'interface PCAPNG tronquée.")
        value = raw[index:index + length]
        if code == 0:
            break
        if code == 9 and length == 1:
            exponent = value[0]
            scale = 2 ** (exponent & 127) if exponent & 128 else 10 ** exponent
            if NANO % scale:
                raise ValueError("Résolution PCAPNG non représentable exactement en nanosecondes.")
            quantum = NANO // scale
        if code == 14 and length == 8:
            offset = struct.unpack(endian + "q", value)[0]
        index = end
    return quantum, offset


def pcapng_records(stream, kind, metadata):
    interfaces = []
    metadata.update(format="pcapng", interfaces=[])
    while kind:
        length_bytes = read_exact(stream, 4)
        prefix = b""
        if kind == SHB:
            prefix = read_exact(stream, 4)
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(prefix)
            if endian is None:
                raise ValueError("Marqueur d'ordre des octets PCAPNG invalide.")
            interfaces.clear()
        length = int.from_bytes(length_bytes, "little" if endian == "<" else "big")
        if length % 4 or not 12 + len(prefix) <= length <= 32 * 1024 * 1024:
            raise ValueError(f"Longueur de bloc PCAPNG invalide : {length}.")
        tail = read_exact(stream, length - 8 - len(prefix))
        if tail[-4:] != length_bytes:
            raise ValueError("Longueur de fin de bloc PCAPNG incohérente.")
        block = kind + length_bytes + prefix + tail
        block_type = struct.unpack(endian + "I", kind)[0]
        ticks = None
        keep = kind == SHB or block_type == 1
        if block_type == 1:
            linktype, _, snaplen = struct.unpack_from(endian + "HHI", block, 8)
            quantum, offset = interface_options(block[16:-4], endian)
            interfaces.append((quantum, offset, snaplen))
            metadata["interfaces"].append({"link_type": linktype, "snaplen": snaplen,
                                           "timestamp_quantum_ns": quantum})
        elif block_type == 6:
            interface, high, low, captured, wire = struct.unpack_from(endian + "IIIII", block, 8)
            if interface >= len(interfaces) or captured > wire or 32 + ((captured + 3) & ~3) > length:
                raise ValueError("Bloc de paquet PCAPNG invalide.")
            quantum, offset, snaplen = interfaces[interface]
            if snaplen and captured > snaplen:
                raise ValueError("Paquet PCAPNG plus grand que la longueur maximale d'interface.")
            ticks = ((high << 32) | low) * quantum + offset * NANO
        elif block_type in {2, 3}:
            raise ValueError("Bloc de paquet PCAPNG ancien ou sans horodatage non pris en charge.")
        yield block, ticks, keep
        kind = stream.read(4)


def extract(source, target, *, offset_seconds=0, duration_seconds=120):
    if offset_seconds < 0 or duration_seconds <= 0:
        raise ValueError("Décalage positif ou nul et durée strictement positive requis.")
    manifest = target.with_suffix(".json")
    if target.exists() or manifest.exists():
        raise FileExistsError("Utiliser de nouveaux chemins pour l'extrait et son manifeste.")
    original_hash, excerpt_hash = hashlib.sha256(), hashlib.sha256()
    count = selected = inversions = selected_inversions = 0
    previous = previous_selected = first_selected = None
    metadata = {}
    with source.open("rb", buffering=1024 * 1024) as original:
        magic = read_exact(original, 4)
        if magic == SHB:
            records = pcapng_records(original, magic, metadata)
        elif magic in FORMATS:
            records = classic_records(original, magic, metadata)
        else:
            raise ValueError("Signature de capture non reconnue.")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb", buffering=1024 * 1024) as excerpt:
            for block, ticks, keep in records:
                original_hash.update(block)
                if ticks is not None:
                    if count == 0:
                        first = ticks
                        start = first + offset_seconds * NANO
                        end = start + duration_seconds * NANO
                    count += 1
                    inversions += previous is not None and ticks < previous
                    previous = ticks
                    keep = start <= ticks < end
                    if keep:
                        if first_selected is None:
                            first_selected = ticks
                        selected_inversions += previous_selected is not None and ticks < previous_selected
                        previous_selected = ticks
                        selected += 1
                if keep:
                    excerpt.write(block)
                    excerpt_hash.update(block)
    if not selected:
        raise ValueError("La fenêtre ne contient aucun paquet.")
    result = {
        "source": str(source), "source_sha256": original_hash.hexdigest(),
        "excerpt": str(target), "excerpt_sha256": excerpt_hash.hexdigest(),
        "source_bytes": source.stat().st_size, "excerpt_bytes": target.stat().st_size,
        "source_packets": count, "excerpt_packets": selected,
        **metadata,
        "source_first_record_utc": utc(first), "source_last_record_utc": utc(previous),
        "window_start_inclusive_utc": utc(start), "window_end_exclusive_utc": utc(end),
        "excerpt_first_record_utc": utc(first_selected), "excerpt_last_record_utc": utc(previous_selected),
        "source_adjacent_inversions": inversions, "excerpt_adjacent_inversions": selected_inversions,
    }
    with manifest.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--offset-seconds", type=int, default=0)
    parser.add_argument("--duration-seconds", type=int, default=120)
    args = parser.parse_args()
    result = extract(args.source, args.target, offset_seconds=args.offset_seconds,
                     duration_seconds=args.duration_seconds)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
