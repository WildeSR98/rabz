# layout.py - раскладка оригинала из захвата -> файл-сверка для тестов движка.
#
# Usage: python -I layout.py <file.pcapng> <client-ip> <server-ip> [--sport N]
#            --packets A-B --real 3,4 --strategy <toml> --profile "<имя>" [--bin <dir>]
#            --out <fixture.toml> --title "…" --source "…" [--segments 1388,512] [--kind quic_initial]
#        or  … --rounds 12:0-12,25:13-25,… instead of --packets/--real
#
# A-B are the packet numbers trace.py prints for the flow: what the original put
# on the wire for one request (answers of the server in between are skipped);
# --real names the packets that carry the request itself. The fixture holds the request
# bytes, the profile's actions in the engine's format (blobs inline as hex) and
# every packet of the layout: seq relative to the request, flags, window, TTL,
# ip_id, option kinds, TSval relative to the request's, payload.
# --segments splits the request into the segments the client sent (the original
# reassembles them before acting).
#
# --rounds is for a flow of several datagrams (UDP): "<request>:<A-B|->" items
# comma-separated. The request is the trace number of the datagram the client
# sent; A-B is what went on the wire after it ("-" — nothing: the original held
# the datagram). Such a fixture is replayed through the Decider, so the limits
# (`-n3`) and the QUIC reassembly are checked as well.
#
# A payload equal to an earlier one in the file is written as `same = N` (the
# number of that packet in the file), so repeated fakes take one line.

import argparse
import struct
import sys
import tomllib
from pathlib import Path

FLAGS = ((0x02, "S"), (0x10, "A"), (0x08, "P"), (0x01, "F"), (0x04, "R"), (0x20, "U"))
BLOB_KEYS = ("blob", "seqovl-pattern", "fakedsplit-pattern", "pattern")


def read_pcapng(path):
    data = Path(path).read_bytes()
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
    """IPv4 TCP frame -> dict with the fields the layout compares."""
    if len(frame) < 34:
        return None
    eth = frame[12:14]
    off = 14
    if eth == b"\x81\x00":
        eth = frame[16:18]
        off = 18
    if eth == b"\x08\x00":
        ip = frame[off:]
    elif frame[0] >> 4 == 4 and frame[9] == 6:
        ip = frame
    else:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ip[9] == 17:  # UDP: ports, ip_id and payload only
        udp = ip[ihl:]
        sport, dport = struct.unpack_from(">HH", udp, 0)
        return {
            "proto": 17, "src": ip[12:16], "dst": ip[16:20], "ttl": ip[8],
            "ip_id": struct.unpack_from(">H", ip, 4)[0], "sport": sport, "dport": dport,
            "seq": 0, "ack": 0, "flags": 0, "win": 0, "options": [], "tsval": None, "mss": None,
            "payload": udp[8:],
        }
    tcp = ip[ihl:]
    sport, dport, seq, ack = struct.unpack_from(">HHII", tcp, 0)
    doff = (tcp[12] >> 4) * 4
    options, tsval, mss = [], None, None
    opt = tcp[20:doff]
    while opt and opt[0] != 0:
        if opt[0] == 1:
            options.append("NOP")
            opt = opt[1:]
            continue
        if len(opt) < 2:
            break
        kind, length = opt[0], opt[1]
        body = opt[2:length]
        if kind == 2 and len(body) == 2:
            mss = struct.unpack(">H", body)[0]
            options.append("MSS")
        elif kind == 3:
            options.append("WS")
        elif kind == 8 and len(body) == 8:
            tsval = struct.unpack(">I", body[:4])[0]
            options.append("TS")
        elif kind == 4:
            options.append("SACKP")
        elif kind == 5:
            options.append("SACK")
        elif kind == 19:
            options.append("MD5")
        else:
            options.append("K%d" % kind)
        if length < 2:
            break
        opt = opt[length:]
    return {
        "proto": 6, "src": ip[12:16], "dst": ip[16:20], "ttl": ip[8], "ip_id": struct.unpack_from(">H", ip, 4)[0],
        "sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": tcp[13],
        "win": struct.unpack_from(">H", tcp, 14)[0], "options": options, "tsval": tsval, "mss": mss,
        "payload": tcp[doff:],
    }


def dotted(a):
    return ".".join(str(b) for b in a)


def address(text):
    return bytes(int(b) for b in text.split("."))


def flag_names(flags):
    return "".join(name for bit, name in FLAGS if flags & bit) or "none"


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return '"%s"' % value.replace("\\", "\\\\").replace('"', '\\"')
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(item) for item in value) + "]"
    raise SystemExit("не записать значение %r" % (value,))


def strategy_text(name, strategy, profile, bin_dir, proto, port):
    """The profile's actions as a strategy file of the engine, blobs inline."""
    with open(strategy, "rb") as f:
        data = tomllib.load(f)
    wanted = next((p for p in data["profile"] if p["name"] == profile), None)
    if wanted is None:
        raise SystemExit("в %s нет профиля «%s»" % (strategy, profile))
    lines = ['name = "%s"' % name, "[[profile]]", 'name = "%s"' % profile,
             'proto = "%s"' % proto, "ports = [%d]" % port]
    if "hostlist-domains" in wanted:
        lines.append("hostlist-domains = %s" % toml_value(wanted["hostlist-domains"]))
    for action in wanted.get("desync", []):
        lines.append("[[profile.desync]]")
        for key, value in action.items():
            if key in BLOB_KEYS and isinstance(value, str) and not value.startswith(("0x", "!")):
                value = "0x" + (Path(bin_dir) / Path(value).name).read_bytes().hex()
            lines.append("%s = %s" % (key, toml_value(value)))
    return "\n".join(lines) + "\n"


class Layout:
    """Строки файла и номера уже записанных нагрузок."""

    def __init__(self, title, source, about):
        self.out = [
            "# %s" % title,
            "# Снимок оригинала: сборка zapret-discord-youtube 2.0.0, winws2.exe v1.0.7, гость стенда.",
            "# Источник: %s" % source,
            "# %s" % about,
            "# Сделано stand/wire/layout.py; править руками не нужно — снять захват и прогнать заново.",
        ]
        self.seen = {}
        self.count = 0

    def packet(self, p, udp, origin, request_ts, ack0, header="[[packet]]"):
        """Один пакет провода — таблицей `header`."""
        self.out += ["", header]
        if not udp:
            self.out.append("seq = %d" % (p["seq"] - origin))
            self.out.append('flags = "%s"' % flag_names(p["flags"]))
            self.out.append("win = %d" % p["win"])
        self.out.append("ttl = %d" % p["ttl"])
        self.out.append("ip_id = %d" % p["ip_id"])
        if not udp:
            self.out.append('options = "%s"' % " ".join(p["options"]))
            ts = ((p["tsval"] - request_ts + 2**31) % 2**32) - 2**31 if p["tsval"] is not None else None
            ack = ((p["ack"] - ack0 + 2**31) % 2**32) - 2**31 if p["flags"] & 0x10 else None
            if ts is not None:
                self.out.append("ts = %d" % ts)
            if ack is not None:
                self.out.append("ack = %d" % ack)
        payload = bytes(p["payload"])
        if payload in self.seen:
            self.out.append("same = %d" % self.seen[payload])
        else:
            self.seen[payload] = self.count
            self.out.append('payload = "%s"' % payload.hex())
        self.count += 1

    def write(self, path):
        Path(path).write_text("\n".join(self.out) + "\n", encoding="utf-8", newline="\n")


def rounds(args, packets, client):
    """Поток из нескольких датаграмм — по раундам: запрос и провод после него."""
    specs = []
    for spec in args.rounds.split(","):
        number, span = spec.split(":")
        new = packets[int(number)]
        if new["src"] != client:
            raise SystemExit("--rounds: %s — не датаграмма клиента" % spec)
        specs.append((new, span))
    # Порт профиля — порт потока: снимок относится к одному потоку.
    ports = {new["dport"] for new, _ in specs}
    if len(ports) != 1:
        raise SystemExit("--rounds: датаграммы идут на разные порты: %s" % sorted(ports))
    layout = Layout(args.title, args.source,
                    "[[round]] — датаграмма клиента и всё, что оригинал положил в провод после неё.")
    layout.out.append(strategy_text(Path(args.out).stem, args.strategy, args.profile, args.bin,
                                    "udp", ports.pop()).rstrip("\n"))
    first_ts = specs[0][0]["ts"]
    for new, span in specs:
        layout.out += [
            "",
            "[[round]]",
            # Время захвата pktmon идёт по 100 нс — в миллисекунды от первой датаграммы потока.
            "at = %d" % ((new["ts"] - first_ts) // 10_000),
            "",
            "[round.request]",
            'src = "%s"' % dotted(new["src"]),
            'dst = "%s"' % dotted(new["dst"]),
            "sport = %d" % new["sport"],
            "dport = %d" % new["dport"],
            "ttl = %d" % new["ttl"],
            "ip_id = %d" % new["ip_id"],
            'payload = "%s"' % bytes(new["payload"]).hex(),
        ]
        if span == "-":
            continue
        first, last = (int(x) for x in span.split("-"))
        # Ответы сервера между пакетами не считаются.
        for p in packets[first : last + 1]:
            if p["src"] == client:
                layout.packet(p, True, 0, None, 0, "[[round.packet]]")
    layout.write(args.out)
    print("%s: раундов %d, пакетов %d" % (Path(args.out).name, len(specs), layout.count))


def single(args, packets, client):
    """Один запрос и провод на него."""
    server = address(args.server)
    first, last = (int(x) for x in args.packets.split("-"))
    # Пакеты серии — только исходящие: ответ сервера между ними не считается.
    series = [p for p in packets[first : last + 1] if p["src"] == client]
    if not series:
        raise SystemExit("пакеты %d-%d — не исходящие клиента" % (first, last))

    # Настоящие части запроса задаются явно: у фейков без дурения по таймштампу
    # тот же TSval и номер последовательности, близкий к запросу, — автоматически
    # их не отличить.
    real = [packets[i] for i in (int(x) for x in args.real.split(","))]
    if not real or any(p["src"] != client for p in real):
        raise SystemExit("--real: нужны номера исходящих пакетов потока")
    udp = series[0]["proto"] == 17
    stamps = {p["tsval"] for p in real}
    if len(stamps) != 1:
        raise SystemExit("у настоящих частей разные таймштампы: %s" % sorted(stamps))
    request_ts = real[0]["tsval"]
    seqovl, shave = 0, 0
    with open(args.strategy, "rb") as f:
        for action in tomllib.load(f)["profile"]:
            if action["name"] == args.profile:
                desync = action.get("desync", [])
                seqovl = max(a.get("seqovl", 0) for a in desync)
                # `udplen` удлиняет датаграмму оригинала: на проводе нет самого
                # запроса, а есть запрос с хвостом. Приращение и есть этот хвост.
                grows = [a.get("increment", 2) for a in desync if a.get("action") == "udplen"]
                if len(grows) > 1:
                    raise SystemExit("в профиле несколько udplen: длину запроса из захвата не узнать")
                shave = grows[0] if grows else 0
    if shave < 0:
        raise SystemExit("udplen укорачивает датаграмму: длину запроса из захвата не узнать")
    origin = min(p["seq"] for p in real) + seqovl
    end = (sum(len(p["payload"]) for p in real) - shave if udp
           else max(p["seq"] + len(p["payload"]) for p in real) - origin)
    request = bytearray(end)
    filled = bytearray(end)
    # Датаграммы встают одна за другой; сегменты — по номеру последовательности.
    offsets = [sum(len(q["payload"]) for q in real[:i]) for i in range(len(real))] if udp else []
    for p, base in zip(real, offsets or [p["seq"] - origin for p in real]):
        for i, byte in enumerate(p["payload"]):
            at = base + i
            if at < 0 or at >= end:
                continue
            if filled[at] and request[at] != byte:
                raise SystemExit("байт %d запроса расходится между частями" % at)
            request[at], filled[at] = byte, 1
    if not end or not all(filled):
        raise SystemExit("в запросе дыры: %d из %d байт" % (filled.count(0), end))

    request = bytes(request)
    dropped = not any(p["payload"] == request and (udp or p["seq"] == origin) for p in series)
    # Вместо оригинала — датаграмма другой длины (`udplen`): последний пакет
    # это запрос с хвостом или его начало.
    last_payload = series[-1]["payload"]
    replaced = dropped and udp and last_payload != request and (
        last_payload.startswith(request) or request.startswith(last_payload))
    head = min(real, key=lambda p: p["seq"])
    mss_client = next((p["mss"] for p in packets if p["src"] == client and p["mss"]), None)
    mss_server = next((p["mss"] for p in packets if p["src"] == server and p["mss"]), None)
    # Файл — стратегия движка с одним профилем (движок читает его как есть)
    # и вслед за ней запрос с раскладкой.
    layout = Layout(args.title, args.source,
                    "[request] — запрос клиента; [[packet]] — что оригинал положил в провод на него,\n"
                    "# в порядке провода: seq, ack и ts относительно запроса.")
    layout.out.append(strategy_text(Path(args.out).stem, args.strategy, args.profile, args.bin,
                                    "udp" if udp else "tcp", head["dport"]).rstrip("\n"))
    layout.out += ["", "[request]", 'payload = "%s"' % request.hex(), 'kind = "%s"' % args.kind,
                   "ttl = %d" % head["ttl"]]
    if not udp:
        layout.out += ['flags = "%s"' % flag_names(head["flags"]), "win = %d" % head["win"],
                       'options = "%s"' % " ".join(head["options"])]
        if request_ts is not None:
            layout.out.append("ts = %d" % request_ts)
        layout.out.append("ack = %d" % head["ack"])
    layout.out += [
        "ip_id = %d" % series[0]["ip_id"],
        "drop = %s" % ("true" if dropped and not replaced else "false"),
    ]
    if replaced:
        layout.out.append("replaced = true")
    if not udp:
        layout.out.append("mss = %d" % min(m for m in (mss_client, mss_server) if m))
    layout.out.append("segments = [%s]" % args.segments)
    for p in series:
        layout.packet(p, udp, origin, request_ts, head["ack"])
    layout.write(args.out)
    print("%s: запрос %d байт, пакетов %d, запрос %s" % (
        Path(args.out).name, end, len(series),
        "заменён датаграммой другой длины" if replaced else "отброшен" if dropped else "проходит"))


def main(argv):
    parser = argparse.ArgumentParser(description="раскладка оригинала из захвата")
    parser.add_argument("pcapng")
    parser.add_argument("client")
    parser.add_argument("server")
    parser.add_argument("--sport", type=int, default=0, help="0 — единственный поток с этим сервером")
    parser.add_argument("--packets", help="номера пакетов в трассе, A-B")
    parser.add_argument("--real", help="номера настоящих частей запроса через запятую")
    parser.add_argument("--rounds", help="поток из нескольких датаграмм: запрос:пакеты, …")
    parser.add_argument("--strategy", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--bin", default="", help="папка bin сборки для заготовок")
    parser.add_argument("--out", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--segments", default="", help="размеры сегментов запроса через запятую")
    parser.add_argument("--kind", default="tls_client_hello", help="вид нагрузки запроса")
    args = parser.parse_args(argv[1:])

    client, server = address(args.client), address(args.server)
    packets = []
    for index, (ts, frame) in enumerate(read_pcapng(args.pcapng)):
        p = parse(frame)
        if not p:
            continue
        if not ((p["src"] == client and p["dst"] == server) or (p["src"] == server and p["dst"] == client)):
            continue
        if args.sport and p["sport"] != args.sport and p["dport"] != args.sport:
            continue
        p["ts"], p["n"] = ts, index
        packets.append(p)
    packets.sort(key=lambda p: (p["ts"], p["n"]))
    if args.rounds:
        rounds(args, packets, client)
    else:
        single(args, packets, client)


if __name__ == "__main__":
    main(sys.argv)
