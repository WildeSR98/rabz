# trace.py - every packet of selected flows in the order it was sent, with
# sequence numbers relative to the ISNs: what a bypass really sends.
#
# Usage: python -I trace.py <file.pcapng> <client-ip> <server-ip> [--sport N]
#            [--port 443] [--proto tcp|udp] [--max 120] [--blobs <dir>] [--hex N]
#            [--dump <dir>]
#
# A flow is client port + server port; without --sport every flow between the
# two addresses is listed, at most --max packets each from the first packet on.
# seq and ack are shown relative to the sender's ISN + 1 and the peer's ISN + 1
# (SYN and SYN-ACK set the bases). Payloads equal to a file of --blobs are
# named after the file, so a fake is told from the real request at a glance.
# For UDP only datagrams from the client are shown, with their length.
# --dump writes every payload sent by the client to <dir>/<n>-<len>.bin, in the
# order of the trace, so that two captures can be compared byte by byte.

import hashlib
import os
import struct
import sys
from collections import OrderedDict

FLAGS = ((0x02, "S"), (0x10, "A"), (0x08, "P"), (0x01, "F"), (0x04, "R"), (0x20, "U"))


def read_args(argv):
    args = argv[1:]
    opts = {"sport": None, "port": 443, "proto": "tcp", "max": 120, "blobs": "", "hex": 0, "any": False, "dump": ""}
    names = {"--sport": "sport", "--port": "port", "--proto": "proto", "--max": "max",
             "--blobs": "blobs", "--hex": "hex", "--dump": "dump"}
    positional = []
    index = 0
    while index < len(args):
        if args[index] in names:
            value = args[index + 1]
            key = names[args[index]]
            opts[key] = value if key in ("proto", "blobs", "dump") else int(value)
            index += 2
        else:
            positional.append(args[index])
            index += 1
    if len(positional) < 3:
        sys.exit(__doc__)
    if positional[2] == "*":
        opts["any"] = True
        positional[2] = "0.0.0.0"
    return positional[0], bytes(int(b) for b in positional[1].split(".")), \
        bytes(int(b) for b in positional[2].split(".")), opts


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
    """IPv4 TCP or UDP frame -> dict, or None. Ethernet with and without a VLAN
    tag, or a raw IP packet."""
    if len(frame) < 34:
        return None
    eth = frame[12:14]
    off = 14
    if eth == b"\x81\x00":
        eth = frame[16:18]
        off = 18
    if eth == b"\x08\x00":
        ip = frame[off:]
    elif frame[0] >> 4 == 4 and frame[9] in (6, 17):
        ip = frame
    else:
        return None
    ihl = (ip[0] & 0x0F) * 4
    proto = ip[9]
    total = struct.unpack_from(">H", ip, 2)[0]
    transport = ip[ihl:total] if total >= ihl else ip[ihl:]
    packet = {"proto": proto, "src": ip[12:16], "dst": ip[16:20], "ttl": ip[8],
              "ip_id": struct.unpack_from(">H", ip, 4)[0]}
    sport, dport = struct.unpack_from(">HH", transport, 0)
    packet.update(sport=sport, dport=dport)
    if proto == 17:
        packet.update(seq=0, ack=0, flags=0, win=0, options=[], payload=transport[8:])
        return packet
    seq, ack = struct.unpack_from(">II", transport, 4)
    doff = (transport[12] >> 4) * 4
    options = []
    opt = transport[20:doff]
    while opt and opt[0] != 0:
        if opt[0] == 1:
            options.append("NOP")
            opt = opt[1:]
            continue
        if len(opt) < 2:
            break
        kind, length = opt[0], opt[1]
        body = opt[2:length] if length >= 2 else b""
        if kind == 2 and len(body) == 2:
            options.append("MSS(%d)" % struct.unpack(">H", body)[0])
        elif kind == 3 and len(body) == 1:
            options.append("WS(%d)" % body[0])
        elif kind == 8 and len(body) == 8:
            tsval, tsecr = struct.unpack(">II", body)
            options.append("TS(%d,%d)" % (tsval, tsecr))
        elif kind == 4:
            options.append("SACKP")
        elif kind == 5:
            options.append("SACK")
        elif kind == 19:
            options.append("MD5")
        elif kind == 34:
            options.append("TFO")
        else:
            options.append("K%d" % kind)
        if length < 2:
            break
        opt = opt[length:]
    packet.update(seq=seq, ack=ack, flags=transport[13], win=struct.unpack_from(">H", transport, 14)[0],
                  options=options, payload=transport[doff:])
    return packet


def dotted(a):
    return ".".join(str(b) for b in a)


def fmt_flags(flags):
    return "".join(name for bit, name in FLAGS if flags & bit) or "none"


def load_blobs(folder):
    blobs = []
    if folder and os.path.isdir(folder):
        for name in sorted(os.listdir(folder)):
            path = os.path.join(folder, name)
            if os.path.isfile(path):
                data = open(path, "rb").read()
                if data:
                    blobs.append((name, data))
    return blobs


PCAPNG, CLIENT, SERVER, OPTS = read_args(sys.argv)
BLOBS = load_blobs(OPTS["blobs"])
PACKETS = []
for index, (ts, frame) in enumerate(read_pcapng(PCAPNG)):
    p = parse(frame)
    if not p:
        continue
    if not OPTS["any"] and not (
            (p["src"] == CLIENT and p["dst"] == SERVER) or (p["src"] == SERVER and p["dst"] == CLIENT)):
        continue
    if p["dport"] != OPTS["port"] and p["sport"] != OPTS["port"]:
        continue
    if (p["proto"] == 6) != (OPTS["proto"] == "tcp"):
        continue
    p["ts"] = ts
    p["n"] = index
    PACKETS.append(p)
PACKETS.sort(key=lambda p: (p["ts"], p["n"]))

if OPTS["any"]:
    # Only the list of the other sides, to pick a server for the trace.
    peers = OrderedDict()
    for p in PACKETS:
        peer = p["dst"] if p["src"] == CLIENT else p["src"]
        item = peers.setdefault(peer, {"out": 0, "outdata": 0, "in": 0, "indata": 0, "flows": set()})
        way = "out" if p["src"] == CLIENT else "in"
        item[way] += 1
        item[way + "data"] += 1 if p["payload"] else 0
        item["flows"].add(p["dport"] if way == "out" else p["sport"])
    print("peers of %s on port %d (%s):" % (dotted(CLIENT), OPTS["port"], OPTS["proto"]))
    for peer, item in peers.items():
        print("  %-16s out %4d (data %4d)  in %4d (data %4d)  flows %d" % (
            dotted(peer), item["out"], item["outdata"], item["in"], item["indata"], len(item["flows"])))
    sys.exit(0)

flows = OrderedDict()
for p in PACKETS:
    if p["src"] == CLIENT and p["dport"] == OPTS["port"]:
        flows.setdefault(p["sport"], []).append(p)
    elif p["src"] == SERVER:
        flows.setdefault(p["dport"], []).append(p)
if OPTS["sport"] is not None:
    flows = {k: v for k, v in flows.items() if k == OPTS["sport"]}


def kind_of(payload):
    """What the payload is: a fake from --blobs, a piece of it, zeros, or data."""
    if not payload:
        return "-"
    for name, blob in BLOBS:
        if payload == blob:
            return name
        if len(payload) < len(blob) and blob.startswith(payload) and len(payload) >= 16:
            return name + "[:%d]" % len(payload)
    if payload.count(0) == len(payload):
        return "zeros x%d" % len(payload)
    return "data"


print("packets between %s and %s on port %d: %d, flows: %d" % (
    dotted(CLIENT), dotted(SERVER), OPTS["port"], len(PACKETS), len(flows)))
for sport, packets in flows.items():
    out = [p for p in packets if p["src"] == CLIENT]
    inc = [p for p in packets if p["src"] == SERVER]
    # Sequence bases: SYN and SYN-ACK, or the first data packet of each side.
    syn = [p for p in out if p["flags"] & 0x02]
    synack = [p for p in inc if p["flags"] & 0x12 == 0x12]
    base_c = (syn[0]["seq"] + 1) if syn else None
    base_s = (synack[0]["seq"] + 1) if synack else None
    if base_c is None:
        data_c = [p["seq"] for p in out if p["payload"]]
        base_c = (min(data_c) if data_c else 0)
    if base_s is None:
        data_s = [p["seq"] for p in inc if p["payload"]]
        base_s = (min(data_s) - 1 if data_s else 0)
    t0 = packets[0]["ts"]
    print("\n== %s:%d -> %s:%d   out %d (data %d), in %d (data %d)" % (
        dotted(CLIENT), sport, dotted(SERVER), OPTS["port"],
        len(out), sum(1 for p in out if p["payload"]), len(inc), sum(1 for p in inc if p["payload"])))
    if OPTS["proto"] == "tcp":
        print("   #    ms dir flags    seq+   ack+   len   win ttl  ip_id  %-44s %s" % ("options", "payload"))
    else:
        print("   #    ms dir     len ttl  ip_id  payload")
    for index, p in enumerate(packets[: OPTS["max"]]):
        ms = (p["ts"] - t0) / 1e4
        direction = ">" if p["src"] == CLIENT else "<"
        kind = kind_of(p["payload"])
        if OPTS["dump"] and p["src"] == CLIENT and p["payload"]:
            name = "%s-%d-%d.bin" % (sport, index, len(p["payload"]))
            os.makedirs(OPTS["dump"], exist_ok=True)
            open(os.path.join(OPTS["dump"], name), "wb").write(p["payload"])
        if OPTS["proto"] != "tcp":
            print("  %3d %6.1f %s %6d %3d %6d  %s %s" % (index, ms, direction, len(p["payload"]), p["ttl"], p["ip_id"], kind,
                                                         "" if kind != "data" else hashlib.sha1(p["payload"]).hexdigest()[:8]))
            continue
        base = base_c if p["src"] == CLIENT else base_s
        peer = base_s if p["src"] == CLIENT else base_c
        seq = p["seq"] - base
        ack = (p["ack"] - peer) if p["flags"] & 0x10 else None
        payload = p["payload"][: OPTS["hex"]].hex() if OPTS["hex"] else ""
        digest = hashlib.sha1(p["payload"]).hexdigest()[:8] if p["payload"] else ""
        print("  %3d %6.1f %s %-6s %+6d %6s %5d %5d %3d %6d  %-44s %s %s %s" % (
            index, ms, direction, fmt_flags(p["flags"]), seq, "-" if ack is None else "%+d" % ack,
            len(p["payload"]), p["win"], p["ttl"], p["ip_id"], " ".join(p["options"]) or "-",
            kind if kind != "data" else "data " + digest, payload, ""))
