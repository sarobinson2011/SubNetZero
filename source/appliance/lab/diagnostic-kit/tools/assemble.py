"""Assemble shared synthetic network evidence without accessing the network."""

from dataclasses import dataclass, replace
from datetime import datetime
import json
import math
from pathlib import Path
import re
import struct

from . import verify_dns


_SECOND = 1_000_000_000
_SLL2 = 276
_MAX_CAPTURE = 262144
_SERVICE_ADDRESS = {"web": "172.28.231.10", "postgresql": "172.28.232.20"}
_STAMP = re.compile(r"(?P<whole>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(?P<fraction>\d{1,9}))?(?P<zone>Z|[+-]\d\d:\d\d)")


@dataclass(frozen=True)
class Frame:
    number: int
    tick: int
    data: bytes


@dataclass(frozen=True)
class Log:
    number: int
    tick: int
    service: str
    message: str


def _require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def _read_capture(path):
    frames = []
    with path.open("rb") as stream:
        header = stream.read(24)
        _require(len(header) == 24 and header[:4] in verify_dns.PCAP_FORMAT, "Expected a classic PCAP header")
        endian, precision = verify_dns.PCAP_FORMAT[header[:4]]
        major, minor, _, _, snaplen, link = struct.unpack_from(f"{endian}HHIIII", header, 4)
        _require((major, minor, link & 0xFFFF) == (2, 4, _SLL2), "Expected Linux cooked v2 PCAP version 2.4")
        while record := stream.read(16):
            number = len(frames) + 1
            _require(len(record) == 16, f"Truncated PCAP record {number}")
            seconds, fraction, captured, original = struct.unpack(f"{endian}IIII", record)
            _require(fraction < precision and 0 < captured == original <= min(snaplen, _MAX_CAPTURE),
                     f"Invalid capture record {number}")
            data = stream.read(captured)
            _require(len(data) == captured, f"Truncated PCAP frame {number}")
            frames.append(Frame(number, seconds * _SECOND + fraction * (_SECOND // precision), data))
    _require(frames, "Capture has no packet records")
    return endian, frames


def _tick(value):
    return round(value * _SECOND)


def _observations(raw):
    observations = json.loads(raw)
    _require(isinstance(observations, dict) and set(observations) == {"health", "items"},
             "Expected only the scored health and items observations")
    for label, observation in observations.items():
        _require(isinstance(observation, dict) and set(observation) == {"status", "started", "ended"}
                 and type(observation["status"]) is int and observation["status"] in (200, 503)
                 and all(type(observation[key]) in (int, float) and math.isfinite(observation[key])
                         for key in ("started", "ended")) and 0 <= observation["started"] <= observation["ended"],
                 f"Invalid observation window for /{label}")
    _require(observations["health"]["status"] == 200
             and observations["health"]["ended"] <= observations["items"]["started"],
             "Health and items observation windows overlap or lack a healthy control")
    return observations


def _log_line(line, number):
    fields = line.split(maxsplit=2)
    _require(len(fields) == 3 and fields[1] in _SERVICE_ADDRESS and fields[2],
             f"Expected a normalized service line at log {number}")
    stamp, service, message = fields
    match = _STAMP.fullmatch(stamp)
    _require(match is not None, f"Invalid normalized timestamp at log {number}")
    seconds = int(datetime.fromisoformat(match["whole"] + match["zone"]).timestamp())
    fraction = int((match["fraction"] or "").ljust(9, "0"))
    return Log(number, seconds * _SECOND + fraction, service, message)


def _load_lane(directory):
    directory = Path(directory)
    endian, frames = _read_capture(directory / "capture.pcap")
    raw = (directory / "observations.json").read_bytes()
    observations = _observations(raw)
    logs = [_log_line(line, number) for number, line in enumerate(
        (directory / "service.log").read_text(encoding="utf-8").splitlines(), 1
    )]
    return endian, frames, raw, observations, logs


def _in_items(frame, observations):
    items = observations["items"]
    return _tick(items["started"]) <= frame.tick <= _tick(items["ended"])


def _first_items(frames, observations):
    candidates = [frame.tick for frame in frames if _in_items(frame, observations)]
    _require(candidates, "Capture has no packet in the scored /items window")
    return min(candidates)


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _neighbor_address(address):
    if address.startswith(b"\xac\x1c") and address[2] in (231, 232):
        return b"\xac\x1d" + address[2:]
    if address == b"\x7f\x00\x00\x01":
        return b"\x7f\x00\x00\x02"
    return address


def _neighbor_frame(frame):
    _require(frame[:2] == b"\x08\x00" and len(frame) >= 40, "Expected an IPv4 SLL2 neighbor frame")
    ip = bytearray(frame[20:])
    header_size = (ip[0] & 15) * 4
    length, fragment = struct.unpack_from("!H2xH", ip, 2)
    protocol = ip[9]
    _require(ip[0] >> 4 == 4 and 20 <= header_size <= length <= len(ip)
             and not (fragment & 0x3FFF) and protocol in (6, 17), "Invalid unfragmented neighbor IPv4 frame")
    source = _neighbor_address(bytes(ip[12:16]))
    destination = _neighbor_address(bytes(ip[16:20]))
    _require(source + destination != ip[12:20], "Neighbor frame has no address in the fixture lane")
    ip[12:20] = source + destination
    ip[10:12] = b"\x00\x00"
    struct.pack_into("!H", ip, 10, _checksum(bytes(ip[:header_size])))

    transport_length = length - header_size
    checksum_at = header_size + (16 if protocol == 6 else 6)
    _require(transport_length >= (20 if protocol == 6 else 8), "Truncated neighbor transport header")
    if protocol == 17:
        _require(struct.unpack_from("!H", ip, header_size + 4)[0] == transport_length,
                 "Unexpected neighbor UDP length")
    ip[checksum_at:checksum_at + 2] = b"\x00\x00"
    pseudo = source + destination + struct.pack("!BBH", 0, protocol, transport_length)
    checksum = _checksum(pseudo + bytes(ip[header_size:length]))
    struct.pack_into("!H", ip, checksum_at, checksum or (0xFFFF if protocol == 17 else 0))
    return frame[:20] + bytes(ip)


def _control(frames, observations, control):
    if control is None:
        return frames, None
    _require(isinstance(control, dict), "Control must be a dictionary")
    kind = control.get("kind")
    if kind == "conflict":
        _require(set(control) == {"kind", "log"} and isinstance(control["log"], str)
                 and len(control["log"].splitlines()) == 1, "Expected one normalized conflict log")
        donor = _log_line(control["log"], 1)
        _require(donor.service == "postgresql" and any(
            signal in donor.message.casefold() for signal in ("database system is shut down", "postgresql stopped")
        ), "Conflict control requires a PostgreSQL stop log")
        start = _tick(observations["items"]["started"])
        return frames, replace(donor, tick=start - 10_000_000)

    _require(kind in ("remove", "late") and set(control) == {"kind", "packet"}
             and type(control["packet"]) is int, "Invalid packet control")
    ordinal = control["packet"]
    chosen = next((frame for frame in frames if frame.number == ordinal), None)
    _require(chosen is not None and _in_items(chosen, observations), "Target packet is outside the /items window")
    result = [frame for frame in frames if frame.number != ordinal]
    if kind == "late":
        result.append(replace(chosen, tick=_tick(observations["items"]["ended"]) + _SECOND))
    return result, None


def _shift_frames(frames, delta, neighbor=False):
    return [replace(frame, tick=frame.tick + delta, data=_neighbor_frame(frame.data) if neighbor else frame.data)
            for frame in frames]


def _write_capture(path, endian, lanes):
    staged = sorted((frame.tick, lane, frame.number, frame.data) for lane, frames in enumerate(lanes) for frame in frames)
    anchors = {}
    with path.open("xb") as output:
        output.write(struct.pack(f"{endian}IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, _MAX_CAPTURE, _SLL2))
        for index, (tick, lane, number, data) in enumerate(staged, 1):
            seconds, fraction = divmod(tick, _SECOND)
            _require(0 <= seconds <= 0xFFFFFFFF, "Shifted packet time is outside the classic PCAP range")
            output.write(struct.pack(f"{endian}IIII", seconds, fraction, len(data), len(data)))
            output.write(data)
            if lane == 0:
                anchors[number] = index
    return anchors


def _shared_logs(lanes, deltas, conflict):
    events = [(log.tick + delta, lane, log.number, log.service, log.message)
              for lane, (logs, delta) in enumerate(zip(lanes, deltas)) for log in logs]
    if conflict is not None:
        events.append((conflict.tick, 3, conflict.number, conflict.service, conflict.message))
    result, anchors = [], {}
    conflict_index = None
    for index, (tick, lane, number, service, message) in enumerate(sorted(events), 1):
        address = _SERVICE_ADDRESS[service]
        if lane == 1:
            address = address.replace("172.28.", "172.29.", 1)
        result.append({"ts": tick / _SECOND, "address": address, "service": service, "message": message})
        if lane == 0:
            anchors[number] = index
        if lane == 3:
            conflict_index = index
    return result, anchors, conflict_index


def assemble(target, neighbor, adjacent, output, control=None) -> dict:
    """Write the shared trace and return one-based target evidence references."""
    endian, target_frames, raw, observations, target_logs = _load_lane(target)
    _, neighbor_frames, _, neighbor_obs, neighbor_logs = _load_lane(neighbor)
    _, adjacent_frames, _, adjacent_obs, adjacent_logs = _load_lane(adjacent)
    _require(adjacent_obs["items"]["status"] == 200, "The adjacent same-lane trace must be healthy")

    neighbor_shift = _first_items(target_frames, observations) - _first_items(neighbor_frames, neighbor_obs)
    before_target = min(_tick(observations["health"]["started"]), *(frame.tick for frame in target_frames),
                        *(log.tick for log in target_logs))
    adjacent_end = max(record.tick for record in [*adjacent_frames, *adjacent_logs])
    adjacent_shift = before_target - 2 * _SECOND - adjacent_end
    target_frames, conflict = _control(target_frames, observations, control)
    neighboring = _shift_frames(neighbor_frames, neighbor_shift, neighbor=True)
    preceding = _shift_frames(adjacent_frames, adjacent_shift)
    events, log_map, conflict_index = _shared_logs(
        (target_logs, neighbor_logs, adjacent_logs), (0, neighbor_shift, adjacent_shift), conflict,
    )

    destination = Path(output)
    _require(destination.is_dir() and not destination.is_symlink(), "Expected an existing output directory")
    _require(not any((destination / name).exists() or (destination / name).is_symlink()
                     for name in ("shared.pcap", "observations.json", "logs.json")), "Shared outputs already exist")
    packet_map = _write_capture(destination / "shared.pcap", endian, (target_frames, neighboring, preceding))
    with (destination / "observations.json").open("xb") as stream:
        stream.write(raw)
    with (destination / "logs.json").open("x", encoding="utf-8") as stream:
        json.dump(events, stream, indent=2, sort_keys=True)
        stream.write("\n")

    result = {
        "target_packets": packet_map,
        "target_logs": log_map,
        "overlap_packets": sum(_in_items(frame, observations) for frame in neighboring),
        "adjacent_packets": len(preceding),
    }
    if conflict_index is not None:
        result["conflict_log_index"] = conflict_index
    return result
