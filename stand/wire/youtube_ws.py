# youtube_ws.py - снимок Youtube WS из захвата оригинала -> файл-сверка для тестов движка.
#
# Usage: python -I youtube_ws.py --mode ws-disorder --title "…" --source "…"
#            --strategy <toml> --profile GooglevideoWS --bin <dir>
#            --first <pcapng>:<sport> --second <pcapng>:<sport>
#            --client <ip> --server <ip> --out <fixture.toml> [--tail 9]
#            [--client-window 255] [--client-scale 8] [--client-syn-window 65535]
#            [--multiplier 128]
#
# Two connections to one address from the original's capture. The first one is
# reset by wssize_first_retry, the second goes with the client's window and
# scale factor rewritten. The fixture holds the profile as the engine reads it
# (blobs inline as hex) and the whole stream: every packet the engine receives
# ([flow.stream.in]) and everything it must send ([[flow.stream.out]]), in wire
# order. seq and ack are relative to the client's ISN + 1 and the server's ISN
# + 1; time counts from the first packet of the first connection.
#
# What the engine received is not on the wire, so it is restored:
# - the client's packets wear the window they had before the edits: 255
#   (SYN: 65535 with scale factor 8) — as in the first connection, where
#   nothing was edited yet; a multiplied window is divided by --multiplier;
# - the ClientHello never reached the wire (dropped): the second connection's
#   one is reassembled from the parts of the split; the first connection's is
#   that same ClientHello — its own is not in the capture;
# - the RST to the client's own stack is not on the wire: it is derived from
#   the ClientHello by dis_reverse (addresses, ports and seq/ack swapped,
#   flags RST, window 0, no options).
# Packets of the client's stack go one by one, a split goes in a burst — that
# is how the parts are told from the originals. Server data is left out: the
# engine does not capture it, only the SYN-ACK. `ip_id` is written for the
# packets that come from the input one (originals and forged): a generated
# series goes with `ip_id=zero`, which Windows replaces on the wire.

import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout  # noqa: E402  (same folder)

FLAGS = ((0x02, "S"), (0x10, "A"), (0x08, "P"), (0x01, "F"), (0x04, "R"), (0x20, "U"))
KINDS = {1: "NOP", 2: "MSS", 3: "WS", 4: "SACKP", 5: "SACK", 8: "TS"}
SYN, RST, ACK, FIN = 0x02, 0x04, 0x10, 0x01
TICKS_PER_MS = 10_000  # pktmon пишет время по 100 нс, не сообщая об этом в файле


def parse(frame):
    """IPv4 TCP frame -> dict with every field the fixture compares."""
    if len(frame) >= 18 and frame[12:14] == b"\x81\x00" and frame[16:18] == b"\x08\x00":
        ip = frame[18:]
    elif len(frame) >= 14 and frame[12:14] == b"\x08\x00":
        ip = frame[14:]
    elif frame[0] >> 4 == 4:
        ip = frame
    else:
        return None
    if ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    ihl = (ip[0] & 0x0F) * 4
    tcp = ip[ihl:]
    sport, dport, seq, ack = struct.unpack_from(">HHII", tcp, 0)
    doff = (tcp[12] >> 4) * 4
    options, mss, ws, ts = [], None, None, None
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
        options.append(KINDS.get(kind, "K%d" % kind))
        if kind == 2 and len(body) == 2:
            mss = struct.unpack(">H", body)[0]
        elif kind == 3 and len(body) == 1:
            ws = body[0]
        elif kind == 8 and len(body) == 8:
            ts = list(struct.unpack(">II", body))
        if length < 2:
            break
        opt = opt[length:]
    return {
        "src": ip[12:16], "dst": ip[16:20], "ttl": ip[8], "ip_id": struct.unpack_from(">H", ip, 4)[0],
        "sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": tcp[13],
        "win": struct.unpack_from(">H", tcp, 14)[0], "options": options, "mss": mss, "ws": ws,
        "ts": ts, "payload": tcp[doff:], "len": len(tcp) - doff,
    }


def flag_names(flags):
    return "".join(name for bit, name in FLAGS if flags & bit) or "none"


def address(text):
    return bytes(int(b) for b in text.split("."))


def signed(value, base):
    """value - base как знаковое 32-битное число."""
    return ((value - base + 2**31) % 2**32) - 2**31


def read_connection(path, client, server, sport):
    """Every TCP packet of the connection in wire order."""
    out = []
    for ts, frame in layout.read_pcapng(path):
        p = parse(frame)
        if p is None or {p["src"], p["dst"]} != {client, server} or sport not in (p["sport"], p["dport"]):
            continue
        out.append((ts, p))
    if len(out) < 4:
        raise SystemExit("%s: соединение %d не найдено" % (path, sport))
    return out


def stack_form(p, opts):
    """Пакет клиента до движка: окно и множитель — как их выставил стек."""
    form = dict(p)
    if p["flags"] & 0x3F == SYN:
        form["win"], form["ws"] = opts.client_syn_window, opts.client_scale
    elif p["win"] == 1:
        form["win"] = opts.client_window
    elif p["win"] and p["win"] % opts.multiplier == 0:
        form["win"] = p["win"] // opts.multiplier
    return form


def stack_rst(hello, client):
    """RST сервера в стек клиента — по dis_reverse: в проводе его нет."""
    return {
        "src": hello["dst"], "dst": hello["src"], "ttl": hello["ttl"], "ip_id": hello["ip_id"],
        "sport": hello["dport"], "dport": hello["sport"], "seq": hello["ack"], "ack": hello["seq"],
        "flags": RST, "win": 0, "options": [], "mss": None, "ws": None, "ts": None,
        "payload": b"", "len": 0, "to": "stack",
    }


class Connection:
    """Соединение как его видит движок: входы и ответы на них."""

    def __init__(self, packets, opts, t0):
        self.client, self.opts = address(opts.client), opts
        self.packets, self.t0 = packets, t0
        self.exchanges = []  # {at, in, out}
        self.client_isn = self.server_isn = None
        self.hello = None  # ClientHello стека

    def build(self, hello, tail):
        """`hello` — ClientHello для соединения, чей собственный в провод не попал;
        `tail` — сколько пакетов стека после ClientHello включить."""
        client = self.client
        base, expected, since_hello = None, None, 0
        packets, index = self.packets, 0
        while index < len(packets):
            ts, p = packets[index]
            at = (ts - self.t0) // TICKS_PER_MS
            flags = p["flags"] & 0x3F
            index += 1
            if p["src"] != client:
                # Сервер: движку нужен только SYN-ACK.
                if flags == SYN + ACK:
                    self.server_isn = p["seq"]
                    self.exchanges.append({"at": at, "in": p, "out": [], "series": False})
                continue
            if flags == SYN:
                self.client_isn, base, expected = p["seq"], (p["seq"] + 1) & 0xFFFFFFFF, 0
                self.exchanges.append({"at": at, "in": stack_form(p, self.opts), "out": [p], "series": False})
                continue
            if flags & RST and self.hello is None:
                # Первый RST соединения — подставной: перед ним стоял сброшенный ClientHello.
                # (RST стека в конце соединения идёт после данных и проходит как есть.)
                previous = self.exchanges[-1]
                if previous["in"]["flags"] & 0x3F != ACK or at - previous["at"] > 100:
                    raise SystemExit("RST идёт не за подставным сбросом")
                if hello is None:
                    raise SystemExit("ClientHello первого соединения не задан")
                # Подставной RST+ACK — копия ClientHello: его номер, подтверждение, TTL и ip_id.
                mine = dict(hello, seq=p["seq"], ack=p["ack"], ttl=p["ttl"], ip_id=p["ip_id"])
                self.exchanges.append(
                    {"at": at, "in": mine, "out": [stack_rst(mine, client), p], "series": False})
                break  # на этом первое соединение закончилось
            # Пакеты стека идут по одному; разрез — пачка пакетов с нагрузкой подряд.
            group = [p]
            while (p["payload"] and index < len(packets) and packets[index][1]["src"] == client
                   and packets[index][1]["payload"] and packets[index][0] - ts < 10 * TICKS_PER_MS):
                group.append(packets[index][1])
                index += 1
            if len(group) == 1:
                if signed(p["seq"], base) != expected:
                    raise SystemExit("пакет стека не с того номера, что ждёт стек: %s" % signed(p["seq"], base))
                self.exchanges.append(
                    {"at": at, "in": stack_form(p, self.opts), "out": [p], "series": False})
                expected += p["len"] + (1 if flags & FIN else 0)  # FIN занимает номер
                since_hello += 1
            else:
                # Части разреза лежат подряд с ожидаемого номера; фейки — с номером далеко позади.
                parts = sorted((g for g in group if 0 <= signed(g["seq"], base) - expected < 4096),
                               key=lambda g: signed(g["seq"], base))
                if len(parts) < 2:
                    raise SystemExit("в пачке меньше двух частей разреза")
                payload, at_seq = b"", expected
                for part in parts:
                    if signed(part["seq"], base) != at_seq:
                        raise SystemExit("части разреза с промежутком")
                    payload += part["payload"]
                    at_seq += part["len"]
                mine = dict(parts[0], payload=payload, len=len(payload), win=self.opts.client_window)
                self.hello = mine
                self.exchanges.append({"at": at, "in": mine, "out": list(group), "series": True})
                expected, since_hello = at_seq, 0
            if self.hello is not None and since_hello > tail:
                break
        if self.client_isn is None or self.server_isn is None:
            raise SystemExit("в соединении нет SYN или SYN-ACK")
        return self


def packet_lines(p, role, client, client_isn, server_isn, same=None, origin=True):
    """Таблица одного пакета: `role` — "in" (dir) или "out" (to). `origin` — пакет
    идёт от входного (оригинал или подставной): его `ip_id` тоже сверяется."""
    from_client = p["src"] == client
    own = (client_isn if from_client else server_isn) + 1
    peer = (server_isn if from_client else client_isn) + 1
    flags = p["flags"] & 0x3F
    if role == "in":
        lines = ['dir = "%s"' % ("out" if from_client else "in")]
    else:
        lines = ['to = "%s"' % p.get("to", "wire")]
    lines += ['flags = "%s"' % flag_names(flags), "seq = %d" % signed(p["seq"], own)]
    if flags & ACK:
        lines.append("ack = %d" % signed(p["ack"], peer))
    lines.append("win = %d" % p["win"])
    if p["options"]:
        lines.append('options = "%s"' % " ".join(p["options"]))
    if p["mss"] is not None:
        lines.append("mss = %d" % p["mss"])
    if p["ws"] is not None:
        lines.append("ws = %d" % p["ws"])
    if p["ts"] is not None:
        lines.append("ts = [%d, %d]" % tuple(p["ts"]))
    lines.append("ttl = %d" % p["ttl"])
    if origin:
        lines.append("ip_id = %d" % p["ip_id"])
    if same is True:
        lines.append("same = true")
    elif isinstance(same, int):
        lines.append("same = %d" % same)
    elif p["payload"]:
        lines.append('payload = "%s"' % bytes(p["payload"]).hex())
    return lines


def main():
    ap = argparse.ArgumentParser(description="снимок Youtube WS из захвата оригинала")
    ap.add_argument("--mode", required=True, help="режим Youtube WS: ws-fake, ws-disorder, ws-disorder2")
    ap.add_argument("--title", required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--strategy", required=True)
    ap.add_argument("--profile", default="GooglevideoWS")
    ap.add_argument("--bin", default=".", help="папка заготовок сборки")
    ap.add_argument("--first", required=True, help="<pcapng>:<sport> — сброшенное соединение")
    ap.add_argument("--second", required=True, help="<pcapng>:<sport> — соединение с правками окна")
    ap.add_argument("--client", required=True)
    ap.add_argument("--server", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tail", type=int, default=9, help="пакетов стека после ClientHello")
    ap.add_argument("--client-window", type=int, default=255)
    ap.add_argument("--client-scale", type=int, default=8)
    ap.add_argument("--client-syn-window", type=int, default=65535)
    ap.add_argument("--multiplier", type=int, default=128)
    args = ap.parse_args()
    client, server = address(args.client), address(args.server)
    first_path, first_port = args.first.rsplit(":", 1)
    second_path, second_port = args.second.rsplit(":", 1)
    second = read_connection(second_path, client, server, int(second_port))
    first = read_connection(first_path, client, server, int(first_port))
    if first[0][0] > second[0][0]:
        raise SystemExit("--first должен быть раньше --second")
    t0 = first[0][0]
    second = Connection(second, args, t0).build(None, args.tail)
    if second.hello is None:
        raise SystemExit("во втором соединении нет разреза ClientHello")
    first = Connection(first, args, t0).build(second.hello, 0)

    out = [
        "# Youtube WS, режим «%s»: %s" % (args.mode, args.title),
        "# Снимок оригинала: сборка zapret-discord-youtube 2.0.0, winws2.exe v1.0.7, гость стенда.",
        "# Источник: %s" % args.source,
        "# [[flow]] — соединение; [[flow.stream]] — обмен: [flow.stream.in] — пакет, который приходит",
        '# в движок, [[flow.stream.out]] — что движок должно отправить: to = "wire" — в провод,',
        '# "stack" — в свой стек. seq и ack относительно ISN клиента + 1 и ISN сервера + 1, время —',
        "# от первого пакета. Out-пакет с same = true несёт нагрузку входного пакета, с same = N —",
        "# нагрузку N-го out-пакета того же обмена; без ip_id — пакет серии (ip_id=zero).",
        "# Окно клиента до правок в проводе не видно: взято %d (SYN — %d, множитель %d) — как в первом"
        % (args.client_window, args.client_syn_window, args.client_scale),
        "# соединении, где правки ещё не действовали; умноженное окно делится на %d." % args.multiplier,
        "# ClientHello первого соединения в провод не попал (сброшен): взят из второго, собранного из частей разреза.",
        "# RST в свой стек в проводе не виден: построен по dis_reverse (адреса, порты и seq/ack меняются местами).",
        "# Сделано stand/wire/youtube_ws.py; править руками не нужно — снять захват и прогнать заново.",
        layout.strategy_text(args.mode, args.strategy, args.profile, args.bin, "tcp", 443).rstrip("\n"),
        "",
        "[wire]",
        'client = "%s"' % args.client,
        'server = "%s"' % args.server,
    ]
    count = 0
    for connection in (first, second):
        out += ["", "[[flow]]", "sport = %d" % connection.packets[0][1]["sport"],
                "client_isn = %d" % connection.client_isn, "server_isn = %d" % connection.server_isn]
        for exchange in connection.exchanges:
            incoming = exchange["in"]
            out += ["", "[[flow.stream]]", "at = %d" % exchange["at"], "", "[flow.stream.in]"]
            out += packet_lines(incoming, "in", client, connection.client_isn, connection.server_isn)
            seen = {}  # нагрузка -> номер первого out-пакета с ней
            for number, p in enumerate(exchange["out"]):
                payload = bytes(p["payload"])
                if not payload:
                    same = None
                elif payload == bytes(incoming["payload"]):
                    same = True
                elif payload in seen:
                    same = seen[payload]
                else:
                    seen[payload] = number
                    same = None
                out += ["", "[[flow.stream.out]]"]
                out += packet_lines(p, "out", client, connection.client_isn, connection.server_isn, same,
                                    origin=not exchange["series"])
                count += 1
    Path(args.out).write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print("%s: потоков %d, обменов %d, пакетов отправки %d" % (
        Path(args.out).name, 2, len(first.exchanges) + len(second.exchanges), count))


if __name__ == "__main__":
    main()
