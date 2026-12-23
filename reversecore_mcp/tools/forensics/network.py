"""Network forensics tools backed by Scapy for PCAP analysis.

Pure Python implementation using Scapy — no external CLI dependencies,
fully container-friendly. Gracefully degrades if Scapy is not installed.
"""

import asyncio
import collections
import functools
import ipaddress
import math
import re
from typing import Any

from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.exceptions import ValidationError
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path

logger = get_logger(__name__)

# Common suspicious ports associated with C2 and malware communication
_SUSPICIOUS_PORTS = {
    4444,
    4445,
    5555,
    6666,
    7777,
    8080,
    8443,
    8888,
    9001,
    9002,
    31337,
    65535,
    1337,
    1234,
    12345,
    54321,
    6667,
    6697,
}

# Known C2 framework beacon intervals (seconds) for detection
_BEACON_INTERVALS_SEC = [60, 120, 180, 240, 300, 600]

# Minimum number of check-ins (connections or data bursts) to call a beacon
_BEACON_MIN_PACKETS = 5
# Silence that separates two data bursts within one long-lived connection
_BURST_IDLE_GAP_SEC = 2.0
_TCP_SYN = 0x02
_TCP_ACK = 0x10

_HTTP_MESSAGE_PATTERN = re.compile(
    rb"(?:(?:GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE) [^ \r\n]+ HTTP/[0-9]\.[0-9]"
    rb"|HTTP/[0-9]\.[0-9] [0-9]{3})"
)

# DGA candidates: a long second-level label that does not read like words
_DGA_PATTERN = re.compile(r"^([a-z0-9]{10,})\.(?:com|net|org|io|cc|ru|cn)$", re.IGNORECASE)
_DGA_MIN_ENTROPY = 2.5
_DGA_MAX_COMMON_PAIR_RATIO = 0.45
# The most frequent English letter pairs
_COMMON_LETTER_PAIRS = frozenset(
    """th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as
    ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns
    di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi
    em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl
    ig tu ev ld ry mp fe bl ab gh ty op ay ex ke fr oo ap gr do ud up go ub ck ew""".split()
)
_TCP_SEQUENCE_MASK = (1 << 32) - 1
_TCP_SEQUENCE_HALF = 1 << 31


def _reassemble_tcp_payloads(
    payload_segments: list[tuple[int, bytes]], max_bytes: int
) -> dict[str, Any]:
    """Reassemble one TCP direction by sequence number.

    Overlapping bytes keep the data from the earliest sequence segment. Exact
    duplicate segments and conflicting overlap bytes are reported separately.
    Gaps remain separate runs instead of being filled with fabricated bytes.
    """
    if not payload_segments:
        return {
            "segments": [],
            "gaps": [],
            "payload_bytes": 0,
            "overlap_bytes": 0,
            "retransmission_count": 0,
            "conflicting_overlap_bytes": 0,
            "truncated": False,
        }

    max_bytes = max(0, max_bytes)
    anchor = int(payload_segments[0][0]) & _TCP_SEQUENCE_MASK
    positioned = []
    for capture_index, (sequence, payload) in enumerate(payload_segments):
        sequence = int(sequence) & _TCP_SEQUENCE_MASK
        relative_sequence = (
            (sequence - anchor + _TCP_SEQUENCE_HALF) & _TCP_SEQUENCE_MASK
        ) - _TCP_SEQUENCE_HALF
        positioned.append((relative_sequence, capture_index, bytes(payload)))
    positioned.sort(key=lambda item: (item[0], item[1]))

    runs: list[dict[str, Any]] = []
    payload_byte_count = 0
    overlap_byte_count = 0
    retransmission_count = 0
    conflicting_overlap_byte_count = 0
    truncated = False

    for sequence_offset, _, payload in positioned:
        if not payload:
            continue

        if not runs or sequence_offset > runs[-1]["end"]:
            available = max_bytes - payload_byte_count
            if available <= 0:
                truncated = True
                continue
            accepted = payload[:available]
            runs.append(
                {
                    "start": sequence_offset,
                    "end": sequence_offset + len(accepted),
                    "payload": bytearray(accepted),
                }
            )
            payload_byte_count += len(accepted)
            if len(accepted) < len(payload):
                truncated = True
            continue

        run = runs[-1]
        overlap_length = max(0, min(run["end"], sequence_offset + len(payload)) - sequence_offset)
        if overlap_length:
            payload_offset = sequence_offset - run["start"]
            existing = run["payload"][payload_offset : payload_offset + overlap_length]
            overlapping_payload = payload[:overlap_length]
            conflicting = sum(
                existing_byte != incoming_byte
                for existing_byte, incoming_byte in zip(existing, overlapping_payload, strict=True)
            )
            overlap_byte_count += overlap_length
            conflicting_overlap_byte_count += conflicting
            if overlap_length == len(payload) and conflicting == 0:
                retransmission_count += 1

        payload_offset = max(0, run["end"] - sequence_offset)
        new_payload = payload[payload_offset:]
        if new_payload:
            available = max_bytes - payload_byte_count
            accepted = new_payload[:available]
            run["payload"].extend(accepted)
            run["end"] += len(accepted)
            payload_byte_count += len(accepted)
            if len(accepted) < len(new_payload):
                truncated = True

    gaps = []
    for previous, following in zip(runs, runs[1:], strict=False):
        missing_bytes = following["start"] - previous["end"]
        if missing_bytes > 0:
            gaps.append(
                {
                    "sequence_start": (anchor + previous["end"]) & _TCP_SEQUENCE_MASK,
                    "sequence_end": (anchor + following["start"]) & _TCP_SEQUENCE_MASK,
                    "missing_bytes": missing_bytes,
                }
            )

    sequence_segments = [
        {
            "sequence_start": (anchor + run["start"]) & _TCP_SEQUENCE_MASK,
            "sequence_end": (anchor + run["end"]) & _TCP_SEQUENCE_MASK,
            "payload": bytes(run["payload"]),
        }
        for run in runs
        if run["payload"]
    ]

    return {
        "segments": sequence_segments,
        "gaps": gaps,
        "payload_bytes": payload_byte_count,
        "overlap_bytes": overlap_byte_count,
        "retransmission_count": retransmission_count,
        "conflicting_overlap_bytes": conflicting_overlap_byte_count,
        "truncated": truncated,
    }


_MAX_PACKET_LIMIT = 1_000_000


@functools.lru_cache(maxsize=4096)
def _normalize_address(address: str) -> str | None:
    """Return the canonical form of an IPv4/IPv6 address, or None if it is not one."""
    try:
        return ipaddress.ip_address(address.strip().split("%")[0]).compressed
    except ValueError:
        return None


def _ip_layer(pkt: Any) -> Any:
    """Return the IPv4 header if the packet has one, else the IPv6 header, else None."""
    for name in ("IP", "IPv6"):
        if pkt.haslayer(name):
            return pkt[name]
    return None


def _tcp_payload(pkt: Any) -> bytes:
    """Return the captured TCP payload, excluding link-layer padding.

    Scapy dissects known ports into protocol layers, so there may be no Raw
    layer. The captured segment is sliced instead; Scapy has already bounded it
    by the length in the IP header.
    """
    tcp = pkt["TCP"]
    segment = getattr(tcp, "original", None)
    data_offset = getattr(tcp, "dataofs", None)
    if not isinstance(segment, bytes) or not isinstance(data_offset, int):
        return b""
    return segment[data_offset * 4 :]


def _is_tls_record(payload: bytes) -> bool:
    """Whether a TCP payload starts with an SSL 3 / TLS record header."""
    return (
        len(payload) >= 5
        and 20 <= payload[0] <= 23
        and payload[1] == 3
        and payload[2] <= 4
        and 0 < int.from_bytes(payload[3:5], "big") <= 16384 + 2048
    )


def _looks_generated(domain: str) -> bool:
    """Heuristic for algorithmically generated domains (misses dictionary DGAs)."""
    match = _DGA_PATTERN.match(domain)
    if not match:
        return False
    label = match[1].lower()
    entropy = -sum(
        count / len(label) * math.log2(count / len(label))
        for count in collections.Counter(label).values()
    )
    common = sum(label[i : i + 2] in _COMMON_LETTER_PAIRS for i in range(len(label) - 1))
    return entropy >= _DGA_MIN_ENTROPY and common / (len(label) - 1) < _DGA_MAX_COMMON_PAIR_RATIO


Endpoint = tuple[str, int]
# (time, source, destination, tcp_flags, payload_length, sequence)
Segment = tuple[float, Endpoint, Endpoint, int, int, Any]


def _group_conversations(packets: Any) -> dict[tuple[str, Endpoint, Endpoint], list[Segment]]:
    """Group TCP/UDP packets of both directions by protocol and endpoint pair."""
    conversations: dict[tuple[str, Endpoint, Endpoint], list[Segment]] = collections.defaultdict(
        list
    )
    for pkt in packets:
        ip = _ip_layer(pkt)
        if ip is None:
            continue
        if pkt.haslayer("TCP"):
            protocol, transport = "TCP", pkt["TCP"]
            flags, length = int(transport.flags), len(_tcp_payload(pkt))
            sequence = getattr(transport, "seq", None)
        elif pkt.haslayer("UDP"):
            protocol, transport = "UDP", pkt["UDP"]
            flags, length, sequence = 0, 1, None  # every datagram is activity
        else:
            continue
        sport, dport = getattr(transport, "sport", 0), transport.dport
        source = (ip.src, sport if isinstance(sport, int) else 0)
        destination = (ip.dst, dport)
        first, second = sorted((source, destination))
        conversations[(protocol, first, second)].append(
            (float(pkt.time), source, destination, flags, length, sequence)
        )
    return conversations


def _initiator(segments: list[Segment]) -> Endpoint:
    """Return the client side of a conversation."""
    for _, source, destination, flags, _, _ in segments:
        if flags & _TCP_SYN:
            return destination if flags & _TCP_ACK else source
    # The capture starts mid-connection: a well-known or suspicious port is the server.
    _, source, destination, _, _, _ = segments[0]
    for is_server_port in (lambda port: 0 < port < 1024, _SUSPICIOUS_PORTS.__contains__):
        if is_server_port(source[1]) != is_server_port(destination[1]):
            return destination if is_server_port(source[1]) else source
    return source


def _client_activity(segments: list[Segment], client: Endpoint) -> tuple[list[float], list[float]]:
    """Return the times of the client's connection starts and data bursts.

    Pure ACK, FIN and RST packets and retransmissions are not activity, so the
    packets of one exchange do not count as separate check-ins.
    """
    starts: list[float] = []
    bursts: list[float] = []
    syn_sequence = data_sequence = None
    last_activity = -math.inf
    for time, source, _, flags, length, sequence in segments:
        if source != client:
            continue
        if flags & _TCP_SYN:
            if sequence == syn_sequence:
                continue
            syn_sequence = sequence
            new_connection = True
        else:
            if not length or (sequence is not None and sequence == data_sequence):
                continue
            data_sequence = sequence
            new_connection = not starts
        if new_connection:
            starts.append(time)
        if new_connection or time - last_activity > _BURST_IDLE_GAP_SEC:
            bursts.append(time)
        last_activity = time
    return starts, bursts


def _periodicity(timestamps: list[float], max_jitter: int) -> dict[str, float] | None:
    """Return interval statistics if the timestamps are regular enough to be a beacon."""
    if len(timestamps) < _BEACON_MIN_PACKETS:
        return None
    ordered = sorted(timestamps)
    intervals = [later - earlier for earlier, later in zip(ordered, ordered[1:], strict=False)]
    if not intervals:
        return None

    average = sum(intervals) / len(intervals)
    std_dev = (sum((x - average) ** 2 for x in intervals) / len(intervals)) ** 0.5
    # Low deviation relative to the mean = periodic; it must also fit the jitter window.
    if not (0 < average <= 3600 and std_dev <= max_jitter and std_dev / average < 0.3):
        return None
    return {
        "avg_interval_sec": round(average, 2),
        "std_dev_sec": round(std_dev, 2),
        "periodicity_score": round(1.0 - (std_dev / average), 3),
    }


def _validate_max_packets(max_packets: int) -> int:
    """Reject non-positive or excessive packet limits (scapy treats -1 as "all")."""
    if isinstance(max_packets, bool) or not isinstance(max_packets, int):
        raise ValidationError("max_packets must be an integer")
    if not 1 <= max_packets <= _MAX_PACKET_LIMIT:
        raise ValidationError(f"max_packets must be between 1 and {_MAX_PACKET_LIMIT}")
    return max_packets


def _dns_records(section: Any, count: int) -> list[Any]:
    """Return the records of a DNS section for both list-style and linked Scapy layers."""
    count = max(0, int(count))
    if section is None:
        return []
    if isinstance(section, (list, tuple)):
        return list(section[:count])
    records = []
    record = section
    for _ in range(count):
        if record is None or getattr(record, "name", None) == "NoPayload":
            break
        records.append(record)
        record = getattr(record, "payload", None)
    return records


def _dns_text(value: Any) -> str:
    """Render DNS names and record data as text."""
    if isinstance(value, bytes):
        return value.decode(errors="replace").rstrip(".")
    return str(value)


def _import_scapy() -> Any:
    """Lazy import of Scapy to avoid import overhead when unused.

    Returns:
        Scapy module tuple (scapy.all module) or raises ImportError.

    Raises:
        ImportError: If scapy is not installed.
    """
    try:
        import scapy.all as scapy  # type: ignore[import]

        return scapy
    except ImportError as exc:
        raise ImportError("scapy is not installed") from exc


@log_execution(tool_name="pcap_analyze")
@track_metrics("pcap_analyze")
@handle_tool_errors
async def pcap_analyze(
    pcap_path: str,
    max_packets: int = 10000,
) -> ToolResult:
    """Summarize sessions, protocols, and packet statistics from a PCAP file.

    Provides a high-level overview including total packets, unique hosts,
    protocol distribution, top talkers, and session summary — ideal as a
    first-pass triage of a PCAP capture.

    Args:
        pcap_path: Path to a PCAP or PCAPNG capture file.
        max_packets: Maximum number of packets to process (default: 10,000).
            For large captures, use a smaller value or filter first.

    Returns:
        ToolResult with protocol breakdown, top talkers, and session summary.
        HTTP and TLS/SSL count packets whose TCP payload begins an HTTP message or
        a TLS record, on any port.

    Example:
        >>> result = await pcap_analyze("/app/workspace/capture.pcap")
        >>> print(result.data["protocol_distribution"])
    """
    validated = validate_file_path(pcap_path)
    max_packets = _validate_max_packets(max_packets)

    try:
        scapy = _import_scapy()
    except ImportError:
        return failure(
            "DEPENDENCY_MISSING",
            "Scapy is not installed",
            hint="Install with: pip install scapy",
        )

    try:
        packets = await asyncio.to_thread(scapy.rdpcap, str(validated), count=max_packets)
    except Exception as exc:
        return failure(
            "PCAP_PARSE_ERROR",
            f"Failed to parse PCAP file: {exc}",
            hint="Ensure the file is a valid PCAP or PCAPNG capture.",
        )

    if len(packets) == 0:
        return success(
            {
                "pcap_path": str(validated),
                "total_packets": 0,
                "message": "PCAP file is empty — no packets found.",
            }
        )

    protocol_counts: dict[str, int] = collections.defaultdict(int)
    src_counts: dict[str, int] = collections.defaultdict(int)
    dst_counts: dict[str, int] = collections.defaultdict(int)
    sessions: set[str] = set()
    total_bytes = 0

    for pkt in packets:
        total_bytes += len(pkt)

        # Protocol detection
        if pkt.haslayer("ICMP"):
            protocol_counts["ICMP"] += 1
        elif pkt.haslayer("IPv6") and any(c.__name__.startswith("ICMPv6") for c in pkt.layers()):
            protocol_counts["ICMPv6"] += 1
        elif pkt.haslayer("TCP"):
            protocol_counts["TCP"] += 1
        elif pkt.haslayer("UDP"):
            protocol_counts["UDP"] += 1
        elif pkt.haslayer("ARP"):
            protocol_counts["ARP"] += 1
        else:
            protocol_counts["Other"] += 1

        # Application layer. Scapy does not load its HTTP/TLS dissectors by default,
        # so those are recognised from the payload.
        payload = _tcp_payload(pkt) if pkt.haslayer("TCP") else b""
        if pkt.haslayer("DNS"):
            protocol_counts["DNS"] += 1
        if pkt.haslayer("HTTP") or _HTTP_MESSAGE_PATTERN.match(payload):
            protocol_counts["HTTP"] += 1
        if pkt.haslayer("TLS") or pkt.haslayer("SSL") or _is_tls_record(payload):
            protocol_counts["TLS/SSL"] += 1

        # IP endpoints
        ip = _ip_layer(pkt)
        if ip is not None:
            src = ip.src
            dst = ip.dst
            src_counts[src] += 1
            dst_counts[dst] += 1

            if pkt.haslayer("TCP"):
                dport = pkt["TCP"].dport
                sport = pkt["TCP"].sport
                sessions.add(f"{src}:{sport}->{dst}:{dport}")
            elif pkt.haslayer("UDP"):
                dport = pkt["UDP"].dport
                sport = pkt["UDP"].sport
                sessions.add(f"{src}:{sport}->{dst}:{dport}/UDP")

    top_sources = sorted(src_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    top_destinations = sorted(dst_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    return success(
        {
            "pcap_path": str(validated),
            "total_packets": len(packets),
            "total_bytes": total_bytes,
            "unique_sessions": len(sessions),
            "protocol_distribution": dict(protocol_counts),
            "top_sources": [{"ip": ip, "packets": cnt} for ip, cnt in top_sources],
            "top_destinations": [{"ip": ip, "packets": cnt} for ip, cnt in top_destinations],
            "truncated": len(packets) >= max_packets,
        }
    )


@log_execution(tool_name="pcap_list_connections")
@track_metrics("pcap_list_connections")
@handle_tool_errors
async def pcap_list_connections(
    pcap_path: str,
    protocol: str | None = None,
    max_packets: int = 50000,
) -> ToolResult:
    """List all unique IP/port connections observed in a PCAP capture.

    Args:
        pcap_path: Path to a PCAP or PCAPNG capture file.
        protocol: Filter by protocol ('tcp', 'udp', or None for all).
        max_packets: Maximum packets to process (default: 50,000).

    Returns:
        ToolResult with unique connection tuples (src_ip, src_port, dst_ip, dst_port).

    Example:
        >>> result = await pcap_list_connections("/app/workspace/capture.pcap", protocol="tcp")
        >>> print(result.data["connections"])
    """
    validated = validate_file_path(pcap_path)
    max_packets = _validate_max_packets(max_packets)

    try:
        scapy = _import_scapy()
    except ImportError:
        return failure(
            "DEPENDENCY_MISSING",
            "Scapy is not installed",
            hint="Install with: pip install scapy",
        )

    try:
        packets = await asyncio.to_thread(scapy.rdpcap, str(validated), count=max_packets)
    except Exception as exc:
        return failure("PCAP_PARSE_ERROR", f"Failed to parse PCAP: {exc}")

    connections: set[tuple[str, ...]] = set()

    for pkt in packets:
        ip = _ip_layer(pkt)
        if ip is None:
            continue

        src_ip = ip.src
        dst_ip = ip.dst

        if pkt.haslayer("TCP") and (protocol is None or protocol.lower() == "tcp"):
            connections.add((src_ip, str(pkt["TCP"].sport), dst_ip, str(pkt["TCP"].dport), "TCP"))
        elif pkt.haslayer("UDP") and (protocol is None or protocol.lower() == "udp"):
            connections.add((src_ip, str(pkt["UDP"].sport), dst_ip, str(pkt["UDP"].dport), "UDP"))

    conn_list = [
        {
            "src_ip": c[0],
            "src_port": int(c[1]),
            "dst_ip": c[2],
            "dst_port": int(c[3]),
            "protocol": c[4],
            "suspicious_port": int(c[3]) in _SUSPICIOUS_PORTS or int(c[1]) in _SUSPICIOUS_PORTS,
        }
        for c in sorted(connections)
    ]

    suspicious = [c for c in conn_list if c["suspicious_port"]]

    return success(
        {
            "pcap_path": str(validated),
            "connections": conn_list[:2000],
            "total_connections": len(conn_list),
            "suspicious_connections": suspicious[:100],
            "suspicious_count": len(suspicious),
            "protocol_filter": protocol,
        }
    )


@log_execution(tool_name="pcap_extract_dns")
@track_metrics("pcap_extract_dns")
@handle_tool_errors
async def pcap_extract_dns(
    pcap_path: str,
    include_responses: bool = True,
    max_packets: int = 50000,
) -> ToolResult:
    """Extract DNS queries and responses from a PCAP capture.

    Useful for identifying C2 domain lookups, DGA patterns, DNS tunneling,
    and suspicious resolution activity.

    Args:
        pcap_path: Path to a PCAP or PCAPNG capture file.
        include_responses: If True, also extract DNS response records (A, AAAA, MX, TXT).
        max_packets: Maximum packets to process (default: 50,000).

    Returns:
        ToolResult with DNS query/response pairs, unique domains, and anomaly flags.
        possible_dga is a heuristic for long names that do not read like words.

    Example:
        >>> result = await pcap_extract_dns("/app/workspace/capture.pcap")
        >>> print(result.data["unique_domains"])
    """
    validated = validate_file_path(pcap_path)
    max_packets = _validate_max_packets(max_packets)

    try:
        scapy = _import_scapy()
    except ImportError:
        return failure(
            "DEPENDENCY_MISSING",
            "Scapy is not installed",
            hint="Install with: pip install scapy",
        )

    try:
        packets = await asyncio.to_thread(scapy.rdpcap, str(validated), count=max_packets)
    except Exception as exc:
        return failure("PCAP_PARSE_ERROR", f"Failed to parse PCAP: {exc}")

    queries: list[dict[str, Any]] = []
    responses: list[dict[str, Any]] = []
    unique_domains: set[str] = set()

    for pkt in packets:
        if not pkt.haslayer("DNS"):
            continue

        dns = pkt["DNS"]

        # Extract queries (qr=0). Scapy exposes parsed questions as a list;
        # some callers and older Scapy versions expose a linked payload chain.
        if dns.qr == 0:
            try:
                question_count = max(0, int(dns.qdcount))
                question_section = dns.qd
                if isinstance(question_section, (list, tuple)):
                    question_records = question_section[:question_count]
                else:
                    question_records = []
                    question = question_section
                    for _ in range(question_count):
                        if question is None or getattr(question, "name", None) == "NoPayload":
                            break
                        question_records.append(question)
                        question = getattr(question, "payload", None)

                for question in question_records:
                    name = question.qname.decode(errors="replace").rstrip(".")
                    qtype = question.qtype
                    unique_domains.add(name)
                    ip = _ip_layer(pkt)
                    queries.append(
                        {
                            "domain": name,
                            "qtype": qtype,
                            "possible_dga": _looks_generated(name),
                            "src_ip": ip.src if ip is not None else None,
                        }
                    )
            except Exception as exc:
                logger.debug("DNS query parse error: %s", exc)

        # Extract responses (qr=1)
        if include_responses and dns.qr == 1 and dns.ancount > 0:
            try:
                for record in _dns_records(dns.an, dns.ancount):
                    rtype = getattr(record, "type", None)
                    if rtype not in (1, 5, 16, 28):  # A, CNAME, TXT, AAAA
                        continue
                    rdata = getattr(record, "rdata", "")
                    if isinstance(rdata, (list, tuple)):
                        rdata = " ".join(_dns_text(item) for item in rdata)
                    rdata_text = _dns_text(rdata)
                    if rdata_text:
                        responses.append(
                            {
                                "domain": _dns_text(getattr(record, "rrname", b"")),
                                "type": rtype,
                                "rdata": rdata_text,
                            }
                        )
            except Exception as exc:
                logger.debug("DNS response parse error: %s", exc)

    possible_dga = [q for q in queries if q.get("possible_dga")]

    return success(
        {
            "pcap_path": str(validated),
            "total_queries": len(queries),
            "total_responses": len(responses),
            "unique_domains": sorted(unique_domains)[:500],
            "unique_domain_count": len(unique_domains),
            "queries": queries[:500],
            "responses": responses[:500] if include_responses else [],
            "possible_dga_domains": possible_dga[:50],
            "dga_count": len(possible_dga),
        }
    )


@log_execution(tool_name="pcap_extract_c2")
@track_metrics("pcap_extract_c2")
@handle_tool_errors
async def pcap_extract_c2(
    pcap_path: str,
    beacon_threshold_sec: int = 60,
    max_packets: int = 100000,
) -> ToolResult:
    """Detect potential C2 traffic patterns in a PCAP capture.

    Detects:
    - Beaconing: one client reaching the same server port at regular intervals,
      measured over connection starts, or over bursts of data separated by more
      than 2 seconds of silence within a long-lived connection.
    - TCP connections to known suspicious ports, one indicator per client,
      server and port.

    Args:
        pcap_path: Path to a PCAP or PCAPNG capture file.
        beacon_threshold_sec: Maximum jitter window (seconds) to consider as beaconing.
        max_packets: Maximum packets to process (default: 100,000).

    Returns:
        ToolResult with C2 indicators, beaconing hosts, and risk assessment.
        risk_level is UNKNOWN when the capture has no TCP or UDP traffic over IP.

    Example:
        >>> result = await pcap_extract_c2("/app/workspace/malware_traffic.pcap")
        >>> print(result.data["suspected_c2_hosts"])
    """
    validated = validate_file_path(pcap_path)
    max_packets = _validate_max_packets(max_packets)

    if not isinstance(beacon_threshold_sec, int) or isinstance(beacon_threshold_sec, bool):
        raise ValidationError("beacon_threshold_sec must be an integer")
    if beacon_threshold_sec <= 0:
        raise ValidationError("beacon_threshold_sec must be greater than 0")
    if beacon_threshold_sec > 3600:
        raise ValidationError("beacon_threshold_sec cannot exceed 3600 seconds")

    try:
        scapy = _import_scapy()
    except ImportError:
        return failure(
            "DEPENDENCY_MISSING",
            "Scapy is not installed",
            hint="Install with: pip install scapy",
        )

    try:
        packets = await asyncio.to_thread(scapy.rdpcap, str(validated), count=max_packets)
    except Exception as exc:
        return failure("PCAP_PARSE_ERROR", f"Failed to parse PCAP: {exc}")

    beacon_criteria = {
        "beacon_threshold_sec": beacon_threshold_sec,
        "max_jitter_sec": beacon_threshold_sec,
        "max_relative_jitter": 0.3,
        "max_interval_sec": 3600,
    }

    if len(packets) == 0:
        return success(
            {
                "pcap_path": str(validated),
                "beacon_threshold_sec": beacon_threshold_sec,
                "beacon_criteria": beacon_criteria,
                "message": "Empty PCAP — no C2 indicators.",
            }
        )

    conversations = _group_conversations(packets)

    # Check-ins per (protocol, client, server, server port)
    flows: dict[tuple[str, str, str, int], dict[str, Any]] = collections.defaultdict(
        lambda: {"starts": [], "bursts": [], "packets": 0, "first_seen": math.inf}
    )
    analyzed_packets = 0
    for (protocol, *_), segments in conversations.items():
        analyzed_packets += len(segments)
        segments.sort(key=lambda segment: segment[0])
        client = _initiator(segments)
        _, source, destination, _, _, _ = segments[0]
        server = destination if source == client else source
        sent = [segment for segment in segments if segment[1] == client]
        starts, bursts = _client_activity(sent, client)

        flow = flows[(protocol, client[0], server[0], server[1])]
        flow["starts"].extend(starts)
        flow["bursts"].append(bursts)
        flow["packets"] += len(sent)
        flow["first_seen"] = min(flow["first_seen"], segments[0][0])

    beaconing_hosts: list[dict[str, Any]] = []
    suspicious_port_hits: list[dict[str, Any]] = []
    for (protocol, src_ip, dst_ip, dport), flow in flows.items():
        if protocol == "TCP" and dport in _SUSPICIOUS_PORTS:
            suspicious_port_hits.append(
                {
                    "dst_ip": dst_ip,
                    "dport": dport,
                    "src_ip": src_ip,
                    "time": flow["first_seen"],
                    "packet_count": flow["packets"],
                }
            )

        series = [("connection_starts", flow["starts"])]
        series += [("data_bursts", bursts) for bursts in flow["bursts"]]
        periodic = [
            {"detection_basis": basis, "event_count": len(times), **statistics}
            for basis, times in series
            if (statistics := _periodicity(times, beacon_threshold_sec))
        ]
        if periodic:
            beaconing_hosts.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dport,
                    "protocol": protocol,
                    "packet_count": flow["packets"],
                    "connection_count": len(flow["starts"]),
                    **max(periodic, key=lambda item: item["periodicity_score"]),
                    "suspicious_port": dport in _SUSPICIOUS_PORTS,
                    "beacon_threshold_sec": beacon_threshold_sec,
                }
            )

    beaconing_hosts.sort(key=lambda x: x["periodicity_score"], reverse=True)
    suspicious_port_hits.sort(key=lambda x: x["time"])

    c2_indicators = len(beaconing_hosts) + len(suspicious_port_hits)
    if c2_indicators > 5:
        risk = "CRITICAL"
    elif c2_indicators:
        risk = "HIGH"
    else:
        risk = "LOW" if analyzed_packets else "UNKNOWN"

    return success(
        {
            "pcap_path": str(validated),
            "beacon_threshold_sec": beacon_threshold_sec,
            "beacon_criteria": beacon_criteria,
            "suspected_c2_hosts": beaconing_hosts[:20],
            "beaconing_count": len(beaconing_hosts),
            "suspicious_port_hits": suspicious_port_hits[:50],
            "suspicious_port_count": len(suspicious_port_hits),
            "risk_level": risk,
            "c2_indicator_count": c2_indicators,
            "analyzed_packets": analyzed_packets,
            "truncated": len(packets) >= max_packets,
        }
    )


@log_execution(tool_name="pcap_reconstruct_stream")
@track_metrics("pcap_reconstruct_stream")
@handle_tool_errors
async def pcap_reconstruct_stream(
    pcap_path: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    max_packets: int = 10000,
    max_bytes: int = 1024 * 1024,  # 1 MB
    src_port: int | None = None,
) -> ToolResult:
    """Reconstruct TCP stream payload from a PCAP capture.

    Selects one TCP flow using its four endpoint values and reassembles each
    direction independently by TCP sequence number. Gaps remain explicit, and
    retransmissions or conflicting overlaps are counted rather than duplicated.

    Args:
        pcap_path: Path to a PCAP or PCAPNG capture file.
        src_ip: Source IPv4 or IPv6 address of the stream.
        dst_ip: Destination IPv4 or IPv6 address of the stream.
        dst_port: Destination TCP port of the stream.
        src_port: Optional source TCP port. If omitted, a source port is inferred
            only when exactly one flow matches the IP addresses and destination port.
        max_packets: Maximum packets to process (default: 10,000).
        max_bytes: Maximum unique payload bytes to reconstruct per direction
            (default: 1 MB).

    Returns:
        ToolResult with separate source-to-destination and reverse streams,
        including sequence ranges, explicit gaps, duplicate retransmission counts,
        and conflicting overlap counts. The top-level hex and ASCII fields show
        source-to-destination bytes; reverse bytes are in ``reverse_stream``.
        Top-level hex omits missing gap bytes, which are listed in
        ``forward_stream.gaps``.

    Example:
        >>> result = await pcap_reconstruct_stream(
        ...     "/app/workspace/capture.pcap",
        ...     src_ip="192.168.1.5",
        ...     dst_ip="10.0.0.1",
        ...     dst_port=4444,
        ...     src_port=52314,
        ... )
    """
    if src_port is not None and (
        isinstance(src_port, bool) or not isinstance(src_port, int) or not 0 <= src_port <= 65535
    ):
        return failure("INVALID_PARAMETER", "src_port must be an integer between 0 and 65535")
    wanted_src = _normalize_address(src_ip)
    wanted_dst = _normalize_address(dst_ip)
    if wanted_src is None or wanted_dst is None:
        return failure("INVALID_PARAMETER", "src_ip and dst_ip must be IPv4 or IPv6 addresses")

    validated = validate_file_path(pcap_path)
    max_packets = _validate_max_packets(max_packets)

    try:
        scapy = _import_scapy()
    except ImportError:
        return failure(
            "DEPENDENCY_MISSING",
            "Scapy is not installed",
            hint="Install with: pip install scapy",
        )

    try:
        packets = await asyncio.to_thread(scapy.rdpcap, str(validated), count=max_packets)
    except Exception as exc:
        return failure("PCAP_PARSE_ERROR", f"Failed to parse PCAP: {exc}")

    flow_packets: list[tuple[Any, str | None, str | None, int, int]] = []
    candidate_source_ports: set[int] = set()

    for pkt in packets:
        ip = _ip_layer(pkt)
        if ip is None or not pkt.haslayer("TCP"):
            continue

        pkt_src = _normalize_address(ip.src)
        pkt_dst = _normalize_address(ip.dst)
        tcp = pkt["TCP"]
        pkt_sport = int(tcp.sport)
        pkt_dport = int(tcp.dport)

        is_forward_endpoint = (
            pkt_src == wanted_src and pkt_dst == wanted_dst and pkt_dport == dst_port
        )
        is_reverse_endpoint = (
            pkt_src == wanted_dst and pkt_dst == wanted_src and pkt_sport == dst_port
        )

        if is_forward_endpoint:
            candidate_source_ports.add(pkt_sport)
        if is_reverse_endpoint:
            candidate_source_ports.add(pkt_dport)
        if is_forward_endpoint or is_reverse_endpoint:
            flow_packets.append((pkt, pkt_src, pkt_dst, pkt_sport, pkt_dport))

    if src_port is None and len(candidate_source_ports) > 1:
        return failure(
            "AMBIGUOUS_TCP_FLOW",
            "Multiple TCP flows match these IP addresses and destination port; specify src_port.",
            candidate_source_ports=sorted(candidate_source_ports),
        )

    selected_src_port = src_port
    if selected_src_port is None and candidate_source_ports:
        selected_src_port = next(iter(candidate_source_ports))

    forward_segments: list[tuple[int, bytes]] = []
    reverse_segments: list[tuple[int, bytes]] = []
    for pkt, pkt_src, pkt_dst, pkt_sport, pkt_dport in flow_packets:
        is_forward = (
            selected_src_port is not None
            and pkt_src == wanted_src
            and pkt_dst == wanted_dst
            and pkt_sport == selected_src_port
            and pkt_dport == dst_port
        )
        is_reverse = (
            selected_src_port is not None
            and pkt_src == wanted_dst
            and pkt_dst == wanted_src
            and pkt_sport == dst_port
            and pkt_dport == selected_src_port
        )
        if not (is_forward or is_reverse):
            continue
        payload = _tcp_payload(pkt)
        if not payload:
            continue

        tcp = pkt["TCP"]
        try:
            sequence = int(tcp.seq)
            flags = int(tcp.flags)
        except (AttributeError, TypeError, ValueError) as exc:
            logger.debug("TCP sequence parse error: %s", exc)
            continue
        if flags & 0x02:  # SYN consumes one sequence number before its payload.
            sequence += 1

        if is_forward:
            forward_segments.append((sequence, payload))
        else:
            reverse_segments.append((sequence, payload))

    forward_data = _reassemble_tcp_payloads(forward_segments, max_bytes)
    reverse_data = _reassemble_tcp_payloads(reverse_segments, max_bytes)

    def describe_direction(
        direction: str,
        direction_src_ip: str,
        direction_src_port: int | None,
        direction_dst_ip: str,
        direction_dst_port: int | None,
        segments: list[tuple[int, bytes]],
        assembled: dict[str, Any],
    ) -> dict[str, Any]:
        described_segments = []
        display_budget = 4096
        for segment in assembled["segments"][:1000]:
            payload = segment["payload"]
            display_payload = payload[:display_budget]
            display_budget -= len(display_payload)
            described_segments.append(
                {
                    "sequence_start": segment["sequence_start"],
                    "sequence_end": segment["sequence_end"],
                    "payload_bytes": len(payload),
                    "hex_dump": display_payload.hex(),
                    "printable_ascii": "".join(
                        chr(byte) if 32 <= byte < 127 else "." for byte in display_payload
                    ),
                    "display_truncated": len(display_payload) < len(payload),
                }
            )
        omitted_segments = max(0, len(assembled["segments"]) - len(described_segments))
        omitted_gaps = max(0, len(assembled["gaps"]) - 1000)
        return {
            "direction": direction,
            "src_ip": direction_src_ip,
            "src_port": direction_src_port,
            "dst_ip": direction_dst_ip,
            "dst_port": direction_dst_port,
            "matching_packets": len(segments),
            "payload_bytes": assembled["payload_bytes"],
            "segments": described_segments,
            "segments_omitted": omitted_segments,
            "gaps": assembled["gaps"][:1000],
            "gaps_omitted": omitted_gaps,
            "overlap_bytes": assembled["overlap_bytes"],
            "retransmission_count": assembled["retransmission_count"],
            "conflicting_overlap_bytes": assembled["conflicting_overlap_bytes"],
            "truncated": assembled["truncated"],
        }

    forward_stream = describe_direction(
        "src_to_dst",
        src_ip,
        selected_src_port,
        dst_ip,
        dst_port,
        forward_segments,
        forward_data,
    )
    reverse_stream = describe_direction(
        "dst_to_src",
        dst_ip,
        dst_port,
        src_ip,
        selected_src_port,
        reverse_segments,
        reverse_data,
    )

    forward_payload = b"".join(segment["payload"] for segment in forward_data["segments"])
    printable_parts = []
    for index, segment in enumerate(forward_data["segments"]):
        if index:
            gap = forward_data["gaps"][index - 1]
            printable_parts.append(f"<GAP:{gap['missing_bytes']} bytes>")
        printable_parts.append(
            "".join(chr(byte) if 32 <= byte < 127 else "." for byte in segment["payload"])
        )
    printable = "".join(printable_parts)

    flow = {
        "src_ip": src_ip,
        "src_port": selected_src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
    }
    total_payload_bytes = forward_data["payload_bytes"] + reverse_data["payload_bytes"]
    total_packet_count = len(forward_segments) + len(reverse_segments)

    return success(
        {
            "pcap_path": str(validated),
            "src_ip": src_ip,
            "src_port": selected_src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "flow": flow,
            "matching_packets": total_packet_count,
            "payload_bytes": total_payload_bytes,
            "hex_dump": forward_payload[:4096].hex(),
            "printable_ascii": printable[:4096],
            "forward_stream": forward_stream,
            "reverse_stream": reverse_stream,
            "truncated": forward_data["truncated"] or reverse_data["truncated"],
            **(
                {
                    "message": "No payload found for the specified TCP flow. Check the IP and port values."
                }
                if total_payload_bytes == 0
                else {}
            ),
        }
    )
