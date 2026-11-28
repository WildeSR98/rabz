# flows.py - compact picture of how TLS ClientHellos left a machine.
#
# Usage: python -I flows.py <file.pcapng> <client-ip> [--dedupe] <sni> [<sni> ...]
#
# For every TCP flow from <client-ip> to port 443 whose ClientHello SNI is one
# of the names, prints one table: every distinct outgoing data segment by
# sequence offset and length - fakes share the offset of the real request - with
# TTL, ip_id, TCP timestamp, and what the server answered.
#
# --dedupe: the capture was taken on the host's physical NIC while the traffic
# came from a VM on the Hyper-V bridge - every packet is then recorded several
# times. Identical packets (same ip_id, sequence, length, timestamp) count once;
# that is right only when the engine gives its generated packets distinct
# ip_id (rabz does in both --ip-id modes).

import struct
import sys
from collections import OrderedDict

import os
PORT = int(os.environ.get("FLOW_PORT", "443"))


def read_args(argv):
    args = list(argv[1:])
    dedupe = "--dedupe" in args
    if dedupe:
        args.remove("--dedupe")
    if len(args) < 3:
        sys.exit(__doc__)
    return args[0], args[1], dedupe, args[2:]


PCAPNG, CLIENT_IP, DEDUPE, TARGETS = read_args(sys.argv)
CLIENT = bytes(int(b) for b in CLIENT_IP.split("."))
NAMES = {name.encode() for name in TARGETS}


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
    """IPv4 TCP or UDP frame -> dict, or None. Understands an Ethernet header
    with and without a VLAN tag and a frame without one."""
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
        ip = frame                      # raw IP, no link header
    else:
        return None
    ihl = (ip[0] & 0x0F) * 4
    proto = ip[9]
    total = struct.unpack_from(">H", ip, 2)[0]
    transport = ip[ihl:total] if total >= ihl else ip[ihl:]
    common = {
        "proto": proto, "src": ip[12:16], "dst": ip[16:20], "ttl": ip[8],
        "ip_id": struct.unpack_from(">H", ip, 4)[0],
    }
    if proto == 17:                     # UDP: QUIC
        sport, dport = struct.unpack_from(">HH", transport, 0)
        common.update(sport=sport, dport=dport, seq=0, ack=0, flags=0, tsval=None,
                      payload=transport[8:], win=0)
        return common
    sport, dport, seq, ack = struct.unpack_from(">HHII", transport, 0)
    doff = (transport[12] >> 4) * 4
    tsval = None
    opt = transport[20:doff]
    while len(opt) >= 2:
        kind = opt[0]
        if kind == 0:
            break
        if kind == 1:
            opt = opt[1:]
            continue
        if kind == 8 and opt[1] == 10:
            tsval = struct.unpack_from(">I", opt, 2)[0]
        opt = opt[opt[1]:]
    common.update(sport=sport, dport=dport, seq=seq, ack=ack, flags=transport[13], tsval=tsval,
                  payload=transport[doff:], win=struct.unpack_from(">H", transport, 14)[0])
    return common


def sni_of(payload):
    """SNI of a TLS ClientHello starting at payload[0], or None."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 43
        pos += 1 + payload[pos]              # session id
        pos += 2 + struct.unpack_from(">H", payload, pos)[0]   # cipher suites
        pos += 1 + payload[pos]              # compression methods
        end = pos + 2 + struct.unpack_from(">H", payload, pos)[0]
        pos += 2
        while pos + 4 <= end:
            etype, elen = struct.unpack_from(">HH", payload, pos)
            if etype == 0 and elen >= 5:
                # server_name: list length (2), name type (1), host length (2), host.
                nlen = struct.unpack_from(">H", payload, pos + 7)[0]
                return payload[pos + 9 : pos + 9 + nlen]
            pos += 4 + elen
    except (struct.error, IndexError):
        return None
    return None


def fmt_flags(flags):
    return "".join(name for bit, name in (
        (0x02, "S"), (0x10, "A"), (0x08, "P"), (0x01, "F"), (0x04, "R")) if flags & bit)


def dotted(a):
    return ".".join(str(b) for b in a)


parsed = []
seen = set()
for ts, frame in read_pcapng(PCAPNG):
    p = parse(frame)
    if not p or not (p["sport"] == PORT or p["dport"] == PORT):
        continue
    p["ts"] = ts
    if DEDUPE:
        sig = (p["proto"], p["src"], p["dst"], p["sport"], p["dport"], p["ip_id"], p["seq"],
               p["ack"], len(p["payload"]), p["tsval"], p["flags"])
        if sig in seen:
            continue
        seen.add(sig)
    parsed.append(p)
parsed.sort(key=lambda p: p["ts"])

flows = OrderedDict()
for p in parsed:
    if p["src"] == CLIENT and p["dport"] == PORT and p["payload"]:
        flows.setdefault((p["sport"], p["dst"], p["proto"]), []).append(p)


def reference_seq(data):
    """The original sequence: the one most data packets share (the fakes)."""
    counts = {}
    for p in data:
        counts[p["seq"]] = counts.get(p["seq"], 0) + 1
    return max(counts, key=counts.get)


def real_request(data, base):
    """What the receiver holds for the first bytes of the stream: segments laid
    over each other in the order they were sent - a later segment replaces an
    earlier one where they cover the same sequence numbers, exactly as the
    receiver's buffer does."""
    stream = bytearray()
    for p in data:
        start = p["seq"] - base
        body = p["payload"]
        if start < 0:
            body = body[-start:]          # bytes before the window are dropped
            start = 0
        end = start + len(body)
        if len(stream) < end:
            stream.extend(b"\x00" * (end - len(stream)))
        stream[start:end] = body
    return bytes(stream)


print("packets on port %d: %d, client flows with data: %d%s" % (
    PORT, len(parsed), len(flows), " (deduped)" if DEDUPE else ""))
for key, data in flows.items():
    sport, dst, proto = key
    base = reference_seq(data)
    name = sni_of(real_request(data, base))
    if name not in NAMES:
        continue
    out = [p for p in parsed if p["src"] == CLIENT and p["sport"] == sport]
    inc = [p for p in parsed if p["dst"] == CLIENT and p["dport"] == sport]
    data_out = [p for p in out if p["payload"]]
    # The ClientHello moment: from the first data packet to 300 ms after it.
    td = data_out[0]["ts"]
    early = [p for p in data_out if p["ts"] - td < 300000]
    # The real segments are the ones shifted off the original sequence; if there
    # are none, the real request is the last segment sent at the original one.
    real = [p for p in early if p["seq"] != base]
    if not real:
        real = [early[-1]]
    real_ts = real[0]["tsval"]
    print("\n%s:%d -> %s  SNI %s   out %d (data %d), in %d" % (
        dotted(CLIENT), sport, dotted(dst), name.decode(), len(out), len(data_out), len(inc)))
    print("  #   ms   seq-X   len  count  ttl  ip_id(first,last)  TSval(first)  d(ts)  flags  kind")
    groups = OrderedDict()
    for p in early:
        groups.setdefault((p["seq"] - base, len(p["payload"])), []).append(p)
    n = 0
    for (off, ln), g in groups.items():
        p = g[0]
        inner = sni_of(p["payload"])
        is_real = any(q in real for q in g)
        if is_real:
            kind = "REAL, whole request" if off == 0 else "REAL part" + (" (pattern in front)" if off < 0 else "")
        elif inner:
            kind = "fake: ClientHello %s" % inner.decode()
        elif p["payload"][:1] == b"\x16":
            kind = "fake: TLS, not a ClientHello"
        elif p["payload"][:1] == b"\x00" and p["payload"][1:2] in (b"\x01", b"\x40"):
            kind = "fake: STUN-looking"
        else:
            kind = "fake: %s" % p["payload"][:8].hex()
        dts = "-" if (p["tsval"] is None or real_ts is None) else "%+d" % (p["tsval"] - real_ts)
        print("  %-3d %-5.1f %+7d %5d %6d  %3d  %5d..%-5d   %-11s  %6s  %-5s  %s" % (
            n, (p["ts"] - td) / 1e4, off, ln, len(g), p["ttl"], g[0]["ip_id"], g[-1]["ip_id"],
            "-" if p["tsval"] is None else p["tsval"], dts, fmt_flags(p["flags"]), kind))
        n += 1
    later = len(data_out) - sum(len(g) for g in groups.values())
    print("  later data segments: %d, client data bytes after the moment: %d" % (
        later, sum(len(p["payload"]) for p in data_out) - sum(len(g[0]["payload"]) * len(g) for g in groups.values())))
    srv_data = sum(len(p["payload"]) for p in inc)
    rst = [p for p in inc if p["flags"] & 0x04]
    print("  server: data %d bytes, RST %d, first inbound: %s" % (
        srv_data, len(rst), ", ".join("%s len=%d" % (fmt_flags(p["flags"]), len(p["payload"])) for p in inc[:5])))
