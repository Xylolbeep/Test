#!/usr/bin/env python3
"""Einfacher Paket-Sniffer für Linux (AF_PACKET) mit optionaler Terminal-UI."""

from __future__ import annotations

import argparse
import os
import socket
import struct
from dataclasses import dataclass
from datetime import datetime, timezone

ETH_P_ALL = 0x0003
ETHERTYPE_IPV4 = 0x0800
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1


@dataclass
class PacketInfo:
    timestamp: str
    src_mac: str
    dst_mac: str
    ethertype: int
    summary: str


def format_mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def format_ipv4(raw: bytes) -> str:
    return ".".join(str(byte) for byte in raw)


def parse_ethernet_frame(frame: bytes) -> tuple[str, str, int, bytes]:
    if len(frame) < 14:
        raise ValueError("Ungültiger Ethernet-Frame: zu kurz")
    dest, src, ethertype = struct.unpack("!6s6sH", frame[:14])
    return format_mac(src), format_mac(dest), ethertype, frame[14:]


def parse_ipv4_packet(packet: bytes) -> tuple[int, int, str, str, bytes]:
    if len(packet) < 20:
        raise ValueError("Ungültiges IPv4-Paket: Header zu kurz")

    version_ihl = packet[0]
    version = version_ihl >> 4
    if version != 4:
        raise ValueError("Kein IPv4-Paket")

    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl:
        raise ValueError("Ungültiges IPv4-Paket: IHL inkonsistent")

    ttl, proto, src, dst = struct.unpack("!8xBB2x4s4s", packet[:20])
    return ttl, proto, format_ipv4(src), format_ipv4(dst), packet[ihl:]


def parse_tcp_segment(segment: bytes) -> tuple[int, int, int, bytes]:
    if len(segment) < 20:
        raise ValueError("Ungültiges TCP-Segment: Header zu kurz")
    src_port, dst_port, sequence, _, offset_reserved_flags = struct.unpack("!HHLLH", segment[:14])
    offset = (offset_reserved_flags >> 12) * 4
    if offset < 20 or len(segment) < offset:
        raise ValueError("Ungültiges TCP-Segment: Data Offset inkonsistent")
    return src_port, dst_port, sequence, segment[offset:]


def parse_udp_datagram(datagram: bytes) -> tuple[int, int, int, bytes]:
    if len(datagram) < 8:
        raise ValueError("Ungültiges UDP-Datagramm: Header zu kurz")
    src_port, dst_port, length, _checksum = struct.unpack("!HHHH", datagram[:8])
    if length < 8:
        raise ValueError("Ungültiges UDP-Datagramm: Länge < Header")
    payload_end = min(length, len(datagram))
    return src_port, dst_port, length, datagram[8:payload_end]


def parse_icmp_packet(packet: bytes) -> tuple[int, int, int, bytes]:
    if len(packet) < 4:
        raise ValueError("Ungültiges ICMP-Paket: Header zu kurz")
    icmp_type, code, checksum = struct.unpack("!BBH", packet[:4])
    return icmp_type, code, checksum, packet[4:]


def decode_packet(raw_data: bytes) -> PacketInfo:
    ts = datetime.now(timezone.utc).isoformat()
    src_mac, dst_mac, ethertype, payload = parse_ethernet_frame(raw_data)

    summary = "Nicht-IPv4 oder nicht unterstütztes Protokoll"
    if ethertype != ETHERTYPE_IPV4:
        return PacketInfo(ts, src_mac, dst_mac, ethertype, summary)

    ttl, proto, src_ip, dst_ip, ip_payload = parse_ipv4_packet(payload)
    ip_summary = f"IPv4 {src_ip} -> {dst_ip}, TTL={ttl}, Proto={proto}"

    parser_by_proto = {
        PROTO_TCP: lambda data: _format_tcp(ip_summary, data),
        PROTO_UDP: lambda data: _format_udp(ip_summary, data),
        PROTO_ICMP: lambda data: _format_icmp(ip_summary, data),
    }

    parser = parser_by_proto.get(proto)
    if parser is None:
        return PacketInfo(ts, src_mac, dst_mac, ethertype, ip_summary)

    return PacketInfo(ts, src_mac, dst_mac, ethertype, parser(ip_payload))


def _format_tcp(ip_summary: str, payload: bytes) -> str:
    src_port, dst_port, seq, tcp_payload = parse_tcp_segment(payload)
    return (
        f"{ip_summary} | TCP {src_port} -> {dst_port}, Seq={seq}, "
        f"Payload={len(tcp_payload)} Bytes"
    )


def _format_udp(ip_summary: str, payload: bytes) -> str:
    src_port, dst_port, length, udp_payload = parse_udp_datagram(payload)
    return (
        f"{ip_summary} | UDP {src_port} -> {dst_port}, Länge={length}, "
        f"Payload={len(udp_payload)} Bytes"
    )


def _format_icmp(ip_summary: str, payload: bytes) -> str:
    icmp_type, code, checksum, icmp_payload = parse_icmp_packet(payload)
    return (
        f"{ip_summary} | ICMP Typ={icmp_type}, Code={code}, Checksum=0x{checksum:04x}, "
        f"Payload={len(icmp_payload)} Bytes"
    )


def print_packet(packet: PacketInfo) -> None:
    print(f"\n[{packet.timestamp}] Ethernet {packet.src_mac} -> {packet.dst_mac}, Ethertype=0x{packet.ethertype:04x}")
    print(f"  {packet.summary}")


def render_ui(recent_packets: list[PacketInfo], total: int, errors: int) -> None:
    os.system("clear")
    print("=== Netzwerk-Sniffer (UI-Modus) ===")
    print(f"Pakete gesamt: {total} | Fehler: {errors} | Angezeigt: {len(recent_packets)}")
    print("Drücke Strg+C zum Beenden.\n")

    for packet in recent_packets[-10:]:
        print(f"[{packet.timestamp}] {packet.src_mac} -> {packet.dst_mac} | {packet.summary}")


def sniff(interface: str | None = None, max_packets: int = 0, ui_mode: bool = False) -> None:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    if interface:
        sock.bind((interface, 0))

    count = 0
    errors = 0
    recent_packets: list[PacketInfo] = []

    print("Starte Sniffer ... (Strg+C zum Beenden)")

    while True:
        raw_data, _ = sock.recvfrom(65535)
        try:
            packet = decode_packet(raw_data)
            recent_packets.append(packet)

            if ui_mode:
                render_ui(recent_packets, count + 1, errors)
            else:
                print_packet(packet)

        except ValueError as exc:
            errors += 1
            if not ui_mode:
                print(f"Warnung: Paket konnte nicht geparst werden ({exc}).")

        count += 1
        if max_packets > 0 and count >= max_packets:
            print(f"\nBeendet nach {count} Paketen.")
            break


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Einfacher Netzwerk-Sniffer")
    parser.add_argument("-i", "--interface", help="Netzwerkinterface (z.B. eth0)")
    parser.add_argument("-n", "--count", type=int, default=0, help="Anzahl Pakete (0 = unendlich)")
    parser.add_argument("--ui", action="store_true", help="Einfache Terminal-Benutzeroberfläche aktivieren")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    try:
        sniff(interface=args.interface, max_packets=args.count, ui_mode=args.ui)
    except KeyboardInterrupt:
        print("\nSniffer gestoppt.")
