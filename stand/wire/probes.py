# probes.py - what one machine sent to one target, in order: for comparing the
# original and rabz probe by probe.
#
# Usage: python -I probes.py <file.pcapng> <client-ip> <target-ip> <blobs-dir> [--dedupe] [--sport N]
#
# --sport N: only the packets of the client's port N - the probe's own flow,
#            without the machine's other traffic to the same address.
# --dedupe: the traffic came from the guest - through the Hyper-V bridge every
# packet is recorded several times; identical copies count once, and so do the
# repeats of one fake (their number is in the engine's counters instead).
#
# Every packet between the client and the target is listed with the payload
# length; a payload that starts like one of the bundle's fake files is named so.
# TCP data segments also show their offset from the first data segment.

import struct
import sys
from pathlib import Path

RAW = sys.argv[1:]
DEDUPE = "--dedupe" in RAW
SPORT = None
if "--sport" in RAW:
    SPORT = int(RAW[RAW.index("--sport") + 1])
    del RAW[RAW.index("--sport"):RAW.index("--sport") + 2]
ARGS = [a for a in RAW if a != "--dedupe"]
PCAPNG, CLIENT_TEXT, TARGET_TEXT, BLOBS = ARGS[0:4]
CLIENT = bytes(int(b) for b in CLIENT_TEXT.split("."))
TARGET = bytes(int(b) for b in TARGET_TEXT.split("."))

# Fake files: the first 16 bytes are enough to tell them apart.
FAKES = []
for path in sorted(Path(BLOBS).glob("*.bin")):
    data = path.read_bytes()
    if len(data) >= 16:
        FAKES.append((data[:16], path.name))


def read_pcapng(path):
    data = open(path, "rb").read()
    pos = 0
    while pos + 12 <= len(data):
        block_type, length = struct.unpack_from("<II", data, pos)
        if length < 12 or pos + length > len(data):
            break
        if block_type == 6:  # enhanced packet block
            body = data[pos + 8 : pos + length - 4]
            _, ts_hi, ts_lo, cap_len, _ = struct.unpack_from("<IIIII", body, 0)
            yield ((ts_hi << 32) | ts_lo), body[20 : 20 + cap_len]
        pos += length


def parse(frame):
    """IPv4 TCP or UDP frame -> dict, or None (Ethernet header with or without a VLAN tag)."""
    if len(frame) < 34:
        return None
    eth = frame[12:14]
    off = 14
    if eth == b"\x81\x00":
        eth = frame[16:18]
        off = 18
    if eth != b"\x08\x00":
        return None
    ip = frame[off:]
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack_from(">H", ip, 2)[0]
    transport = ip[ihl:total] if total >= ihl else ip[ihl:]
    common = {
        "src": ip[12:16], "dst": ip[16:20], "proto": ip[9],
        "ip_id": struct.unpack_from(">H", ip, 4)[0], "ttl": ip[8],
    }
    if ip[9] == 17:
        if len(transport) < 8:
            return None
        sport, dport, ulen = struct.unpack_from(">HHH", transport, 0)
        common.update(sport=sport, dport=dport, payload=transport[8:ulen] if ulen else transport[8:], flags="")
        return common
    if ip[9] != 6 or len(transport) < 20:
        return None
    sport, dport, seq = struct.unpack_from(">HHI", transport, 0)
    doff = (transport[12] >> 4) * 4
    tsval = None
    opt = transport[20:doff]
    while len(opt) >= 2 and opt[0] != 0:
        if opt[0] == 8 and opt[1] == 10:
            tsval = struct.unpack_from(">I", opt, 2)[0]
        opt = opt[max(opt[1], 2):]
    common.update(sport=sport, dport=dport, seq=seq, flags=transport[13], payload=transport[doff:], tsval=tsval)
    return common


packets = []
seen = set()
for ts, frame in read_pcapng(PCAPNG):
    p = parse(frame)
    if not p or not ((p["src"] == CLIENT and p["dst"] == TARGET) or (p["src"] == TARGET and p["dst"] == CLIENT)):
        continue
    if SPORT is not None and not ((p["src"] == CLIENT and p["sport"] == SPORT) or (p["dst"] == CLIENT and p["dport"] == SPORT)):
        continue
    # Through the Hyper-V bridge every packet of the guest is recorded several
    # times. A fake may share the ip_id and the length with the real packet,
    # so datagrams are told apart by their contents.
    sig = (p["src"], p["proto"], p["sport"], p.get("seq"), p["ip_id"], len(p["payload"]),
           p["tsval"] if p["proto"] == 6 else hash(p["payload"][:64]))
    if DEDUPE:
        if sig in seen:
            continue
        seen.add(sig)
    p["ts"] = ts
    packets.append(p)
packets.sort(key=lambda p: p["ts"])
if not packets:
    sys.exit(0)
t0 = packets[0]["ts"]
outbound = [p for p in packets if p["src"] == CLIENT and p["payload"]]
base = outbound[0]["seq"] if outbound and outbound[0]["proto"] == 6 else 0
real_ts = None
if outbound and outbound[0]["proto"] == 6:
    # The real segment's timestamp: the latest TSval among the first packets sent.
    real_ts = max(p["tsval"] or 0 for p in outbound[:12])

# How many packets to list; more goes into one summary line.
LIMIT = int(__import__("os").environ.get("PROBE_LIMIT", "40"))
# What the client sent, by kind: fakes by file, real segments, plain datagrams.
kinds = {}
for p_ in outbound:
    head = p_["payload"][:16]
    kind = next((name for fake, name in FAKES if head == fake), None)
    if kind is None:
        kind = "REAL data" if p_["proto"] == 6 else "datagram"
    kinds[kind] = kinds.get(kind, 0) + 1
print("from the client: " + ", ".join("%s x%d" % (k, v) for k, v in sorted(kinds.items())))
print("packets: %d, from the client with payload: %d" % (len(packets), len(outbound)))
for p in packets[:LIMIT]:
    way = "->" if p["src"] == CLIENT else "<-"
    note = ""
    if p["src"] == CLIENT and p["payload"]:
        head = p["payload"][:16]
        for fake, name in FAKES:
            if head == fake:
                note = "fake " + name
                break
        else:
            if p["proto"] == 17:
                note = "datagram"
            else:
                note = "REAL data"
    if p["proto"] == 6:
        detail = "seq%+d" % (p["seq"] - base) if p["src"] == CLIENT else "ack"
        if p["src"] == CLIENT and p["tsval"] is not None and real_ts is not None and p["tsval"] != real_ts:
            note = (note + " (TSval %+d)" % (p["tsval"] - real_ts)).strip()
    else:
        detail = ""
    print("  %6.1f ms %s %s %5d->%-5d len %5d  %s %s" % (
        (p["ts"] - t0) / 1e4, way, "tcp" if p["proto"] == 6 else "udp", p["sport"], p["dport"],
        len(p["payload"]), detail, note))
if len(packets) > LIMIT:
    print("  ... %d more" % (len(packets) - LIMIT))
