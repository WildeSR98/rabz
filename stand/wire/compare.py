# compare.py - два захвата одной пробы (оригинал и движок) поток за потоком.
#
# Usage: python -I compare.py <оригинал.pcapng> <движок.pcapng> <ip-клиента>
#            [--udp] [--burst 1500] [--server <ip>] [--sni <хост>] [--sport <порт>]
#            [--blobs <папка bin сборки>] [--base1 <захват>] [--base2 <захват>]
#
# TCP-поток считается от SYN клиента. Сверяется фаза запроса: SYN (окно, MSS,
# множитель, порядок опций), пустые ACK до запроса (окно), затем серия
# воздействий — всё, что клиент отправил с нагрузкой или сбросом от первого
# пакета с нагрузкой до первого ответа сервера с нагрузкой или сбросом, паузы
# больше 100 мс (серия идёт подряд, повторяет её уже стек) или --burst мс — в
# порядке провода: номер относительно первого байта данных, длина, флаги, окно,
# порядок опций, TTL. Пустые ACK после первых данных сверяются, только когда хоть
# один несёт окно, отличное от окна рукопожатия (правка окна `Youtube WS`):
# когда такой ACK пошлёт стек, от движка не зависит. Пустые подтверждения
# сервера на фейки серию не кончают: после них она продолжается только пакетом
# клиента вплотную (до 5 мс) к предыдущему. Не сравниваются таймштампы и ip_id
# (при ip_id=zero его ставит Windows).
#
# Нагрузка. --base1 и --base2 — два захвата той же пробы без перехватчика: по ним
# известен настоящий запрос клиента и позиции его случайных полей — байты, в которых
# два прогона расходятся. Пакет с нагрузкой получает вид:
#   R  свои данные — совпадает с запросом вне случайных полей;
#   O  перекрытие — первые k байт взяты из заготовки (--blobs), остальное — свои данные;
#   T  заготовка — вся нагрузка равна заготовке фейка или её отрезку;
#   U  неизвестно — ни то ни другое.
# У заготовок не считаются поле random заготовки ClientHello (байты 11..42) и её
# session id. Виды, k и нагрузки заготовок должны совпасть: так ловится испорченная
# заготовка, перепутанный порядок (фейк на месте настоящей части) и неверная заготовка,
# а случайные поля двух сессий клиента расхождением не считаются. Два неизвестных,
# равные после последней точки, равны: это фейк чужого имени со случайной меткой
# (hostfakesplit). Без захватов без перехватчика неизвестного нет: всё, что не
# заготовка, считается своими данными.
#
# Потоки захватов сопоставляются по адресу и порту сервера, затем по порядку; с
# --sni, --sport и у датаграмм адрес не учитывается (DNS может ответить иначе):
# поток узнаётся по имени в запросе или по порту клиента. --server оставляет
# только потоки к адресу пробы (без неё чужой трафик гостя попадает в отчёт).
# Выход: 0 — всё совпало, 1 — есть отличия, 2 — раскладка совпала, но настоящего запроса в
# захватах без перехватчика нет и нагрузка сверена не полностью.

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout  # noqa: E402  (same folder)
import youtube_ws as y  # noqa: E402  (same folder)


def read_args(argv):
    args = list(argv[1:])
    udp = "--udp" in args
    if udp:
        args.remove("--udp")
    options = {}
    for name in ("--burst", "--server", "--sni", "--sport", "--blobs", "--base1", "--base2"):
        if name in args:
            at = args.index(name)
            options[name[2:]] = args[at + 1]
            del args[at:at + 2]
    if len(args) != 3:
        # Заголовок файла — комментарии, не строка документации: __doc__ пуст.
        sys.exit(__doc__ or "compare.py: нужны <оригинал.pcapng> <движок.pcapng> <ip-клиента> "
                 "[--udp] [--server <ip>] [--sni <хост>] [--sport <порт>] [--blobs <папка>] "
                 "[--base1 <захват>] [--base2 <захват>]")
    return {
        "original": args[0], "engine": args[1], "client": y.address(args[2]), "udp": udp,
        "burst": int(options.get("burst", 1500)),
        "server": y.address(options["server"]) if "server" in options else None,
        "sni": options["sni"].encode() if "sni" in options else None,
        "sport": int(options["sport"]) if "sport" in options else None,
        "blobs": [path.read_bytes() for path in sorted(Path(options["blobs"]).glob("*.bin"))]
        if "blobs" in options else [],
        "base": [options.get("base1"), options.get("base2")],
    }


def masked(payload):
    """Нагрузка без поля random заготовки ClientHello (байты 11..42) и её session id:
    они свои у каждого запроса."""
    if len(payload) >= 44 and payload[:3] == b"\x16\x03\x01":
        body = bytearray(payload)
        body[11:43] = bytes(32)
        end = min(44 + payload[43], len(payload))
        body[44:end] = bytes(end - 44)
        return bytes(body)
    return bytes(payload)


def digest(payload):
    return hashlib.sha1(masked(payload)).hexdigest()[:12]


def tcp_flows(path, client, server=None, sni=None, sport=None):
    """Потоки от SYN клиента с нагрузкой или сбросом:
    (адрес сервера, порт), пакеты (время, пакет, от клиента) в порядке провода."""
    flows = {}
    for ts, frame in layout.read_pcapng(path):
        p = y.parse(frame)
        if p is None:
            continue
        mine = p["src"] == client
        if not mine and p["dst"] != client:
            continue
        key = (p["dst"], p["dport"], p["sport"]) if mine else (p["src"], p["sport"], p["dport"])
        if (server and key[0] != server) or (sport and key[2] != sport):
            continue
        flows.setdefault(key, []).append((ts, p, mine))
    out = []
    for key in sorted(flows, key=lambda key: flows[key][0][0]):
        packets = flows[key]
        sent = [(ts, p) for ts, p, mine in packets if mine]
        if not sent or sent[0][1]["flags"] & 0x3F != y.SYN:
            continue  # поток начался до захвата
        if not any(p["payload"] or p["flags"] & y.RST for _, p in sent[1:]):
            continue  # рукопожатие без запроса
        if sni and not mentions(sent, sni):
            continue
        out.append((key[:2], packets))
    return out


def mentions(sent, name):
    """Имя есть в запросе потока — целиком или двумя половинами: разрез по имени
    делит его внутри себя (www.yo | utube.com)."""
    data = b"".join(bytes(p["payload"]) for _, p in sent)
    return name in data or all(part in data for part in (name[:len(name) // 2], name[len(name) // 2:]))


def phase(packets, burst, gap=100, grace=5):
    """Фаза запроса — пакеты клиента от SYN до конца серии воздействий.
    Серию кончает первый ответ сервера с нагрузкой или сбросом, пауза больше
    gap мс после первых данных (серия идёт подряд, а повторяет её уже стек)
    или предел --burst мс. Пустые подтверждения сервера на фейки серию не
    кончают — они могут влететь в её середину, — но после них она продолжается
    только пакетом клиента не позже grace мс за предыдущим (хвост разреза
    нулевой длины такой же пустой ACK, что и реакция стека, — их различает
    только время): всё, что позже, — реакция стека, а не воздействие."""
    out, first_data, last, answered = [], None, None, False
    for ts, p, mine in packets:
        if not mine:
            if first_data is None:
                continue
            if p["payload"] or p["flags"] & y.RST:
                break  # сервер ответил или сбросил: серия кончилась
            answered = True
            continue
        flags = p["flags"] & 0x3F
        if p["payload"] and first_data is None:
            first_data = ts
        if first_data is not None and (ts - first_data) // y.TICKS_PER_MS > burst:
            break
        if not p["payload"] and not flags & (y.SYN | y.ACK | y.RST):
            continue  # пустой FIN и прочее не в счёт
        if last is not None and (ts - last) // y.TICKS_PER_MS > gap:
            break  # пауза: серия кончилась
        if answered and (last is None or (ts - last) // y.TICKS_PER_MS > grace):
            break  # после ответа сервера с паузей — реакция стека, а не серия
        out.append((ts, p))
        if first_data is not None:
            last = ts
    return out


def udp_flows(path, client, server=None, sport=None):
    """Датаграммы клиента по потокам: (адрес, порт), (время, длина, TTL, нагрузка) по порядку."""
    flows = {}
    for ts, frame in layout.read_pcapng(path):
        p = layout.parse(frame)
        if not p or p["proto"] != 17 or p["src"] != client or (server and p["dst"] != server) \
                or (sport and p["sport"] != sport):
            continue
        flows.setdefault((p["dst"], p["dport"]), []).append((ts, len(p["payload"]), p["ttl"], p["payload"]))
    return [(key, sorted(flows[key], key=lambda item: item[0])) for key in sorted(flows, key=lambda k: flows[k][0][0])]


def real_request(packets, burst):
    """Настоящий запрос из захвата без перехватчика: данные фазы запроса по номерам,
    непрерывный кусок от первого байта. Повторы (заблокированный хост — стек
    передаёт ClientHello снова) не мешают."""
    sent = phase(packets, burst)
    base = (sent[0][1]["seq"] + 1) & 0xFFFFFFFF
    seen = {}
    for _, p in sent:
        if p["payload"]:
            at = y.signed(p["seq"], base)
            seen.update((at + index, byte) for index, byte in enumerate(bytes(p["payload"])))
    out = bytearray()
    while len(out) in seen:
        out.append(seen[len(out)])
    return bytes(out) if out else None


class Judge:
    """Вид пакета с нагрузкой: R, O, T или U — по настоящему запросу и заготовкам."""

    def __init__(self, real, zones, blobs):
        self.real, self.zones, self.blobs = real, zones, blobs
        self.plain = [masked(blob) for blob in blobs]

    def own(self, at, payload, start=0):
        """Нагрузка от байта start — данные запроса с номера at, вне случайных полей."""
        if self.real is None or at + start < 0 or at + len(payload) > len(self.real):
            return False
        return all(byte == self.real[at + index] for index, byte in enumerate(payload)
                   if index >= start and at + index not in self.zones)

    def template(self, payload):
        """Нагрузка равна заготовке или её отрезку (без random и session id заготовки)."""
        if not self.blobs or len(payload) < 8:
            return False
        body = masked(payload)
        for blob, plain in zip(self.blobs, self.plain):
            if len(blob) < len(payload):
                continue
            if plain[:len(payload)] == body:
                return True  # с начала заготовки
            found = blob.find(payload, 1)
            if found >= 0:
                return True  # точный отрезок
            # Отрезок, задевающий поле random заготовки: оно не считается с обеих сторон.
            # Сверенных байтов должно быть больше половины: окно целиком в случайном
            # поле сравнивало бы маску с маской, и всякая короткая нагрузка была бы заготовкой.
            for at in range(1, min(43, len(blob) - len(payload) + 1)):
                low, high = max(0, 11 - at), min(len(payload), 43 - at)
                # Окно не задевает случайного поля — это точный отрезок, он проверен выше.
                if high <= low:
                    continue
                if (len(payload) - (high - low)) * 2 <= len(payload):
                    continue
                window, query = bytearray(blob[at:at + len(payload)]), bytearray(payload)
                window[low:high], query[low:high] = bytes(high - low), bytes(high - low)
                if window == query:
                    return True
        return False

    def segment(self, at, payload):
        """Сегмент TCP с номера at: (вид, k, нагрузка заготовки)."""
        if self.real is None:
            return ("T", len(payload), payload) if self.template(payload) else ("R", len(payload), b"")
        if self.own(at, payload):
            return "R", len(payload), b""
        for cut in range(len(payload) - 1, 0, -1):
            if self.template(payload[:cut]) and self.own(at, payload, cut):
                return "O", cut, bytes(payload[:cut])
        if self.template(payload):
            return "T", len(payload), bytes(payload)
        return "U", 0, bytes(payload)

    def datagram(self, payload, real, zones):
        """Датаграмма UDP: (вид, k, нагрузка шаблона); R — равна датаграмме запроса вне случайных полей."""
        if real is not None and any(
                len(item) == len(payload) and all(a == b for index, (a, b) in enumerate(zip(payload, item))
                                                   if index not in random)
                for item, random in zip(real, zones)):
            return "R", len(payload), b""
        if self.template(payload):
            return "T", len(payload), bytes(payload)
        return "U", 0, bytes(payload)


def judge_of(bases, blobs, udp, burst):
    """Судья по двум захватам без перехватчика: настоящий запрос и позиции случайных полей."""
    if len(bases) != 2:
        return Judge(None, set(), blobs)
    if udp:
        first = [[bytes(item[3]) for item in items] for items in bases]
        if len(first[0]) != len(first[1]):
            return Judge(None, set(), blobs)
        zones = [{index for index, (a, b) in enumerate(zip(one, two)) if a != b} if len(one) == len(two)
                 else set(range(len(one))) for one, two in zip(first[0], first[1])]
        return Judge(first[0], zones, blobs)
    one, two = (real_request(base, burst) for base in bases)
    if one is None or two is None or len(one) != len(two):
        return Judge(None, set(), blobs)
    # Случайное поле длинное, и один его байт в двух прогонах может совпасть случайно:
    # за каждым расходящимся байтом ещё шесть считаются случайными.
    zones = {index + step for index in range(len(one)) if one[index] != two[index] for step in range(7)}
    return Judge(one, zones, blobs)


def same_tail(a, b):
    """Две нагрузки равны после последней точки: фейк чужого имени отличается только меткой."""
    return len(a) == len(b) and b"." in a and b"." in b and a[a.rindex(b"."):] == b[b.rindex(b"."):]


def equal(a, b):
    """Равенство записей. У данных сверяются вид, k и нагрузка заготовки; у неизвестных
    нагрузка — только по хвосту после последней точки."""
    if a[0] != "данные":
        return a == b
    if a[:-3] != b[:-3]:
        return False
    if a[-4] == "U":
        return a[-1] == b[-1] or same_tail(a[-1], b[-1])
    return a[-3:-1] == b[-3:-1]


def tcp_records(packets, burst, judge):
    """Записи фазы запроса потока: SYN, пустые ACK, данные (с видом) и сбросы.
    Данные: вид, k, отпечаток заготовки и сама нагрузка (у неизвестных — для хвоста).
    Пустые ACK после первых данных остаются, только если хоть один несёт окно,
    отличное от окна рукопожатия, — правку окна (`Youtube WS`); иначе они ничего
    не говорят о воздействии, а момент, когда их пошлёт стек, от движка не зависит."""
    sent = phase(packets, burst)
    base = (sent[0][1]["seq"] + 1) & 0xFFFFFFFF
    records, handshake, data = [], None, False
    for index, (ts, p) in enumerate(sent):
        flags = p["flags"] & 0x3F
        options = " ".join(p["options"])
        if p["payload"]:
            data = True
            seq = y.signed(p["seq"], base)
            kind, cut, template = judge.segment(seq, bytes(p["payload"]))
            records.append(["данные", seq, p["len"], flags, p["win"], options, p["ttl"], kind, cut,
                            digest(template), template if kind == "U" else b""])
        elif flags & y.RST:
            records.append(["сброс", y.signed(p["seq"], base), flags, p["win"], options, p["ttl"]])
        elif index == 0:
            records.append(["SYN", p["win"], p["mss"], p["ws"], options])
        elif flags == y.ACK:
            records.append(["ACK", p["win"], options, data])
            if handshake is None:
                handshake = p["win"]
    if not any(record[0] == "ACK" and record[3] and record[1] != handshake for record in records):
        records = [record for record in records if record[0] != "ACK" or not record[3]]
    return [record[:3] if record[0] == "ACK" else record for record in records]


def udp_records(items, judge):
    """Записи датаграмм: длина, TTL, вид, k, отпечаток заготовки, нагрузка (у неизвестных)."""
    records = []
    for _, length, ttl, payload in items:
        kind, cut, template = judge.datagram(bytes(payload), judge.real, judge.zones)
        records.append(["данные", length, ttl, kind, cut, digest(template), template if kind == "U" else b""])
    return records


def show(item):
    """Запись текстом; сама нагрузка неизвестных не печатается — только её отпечаток."""
    return " ".join(str(part) for part in (item[:-1] if item[0] == "данные" else item))


def compare_lists(label, original, engine):
    """Сверяет два списка записей; возвращает 1 при отличии."""
    limit = min(len(original), len(engine))
    for at in range(limit):
        if not equal(original[at], engine[at]):
            print("  %s: ОТЛИЧАЕТСЯ, запись %d из %d" % (label, at + 1, limit))
            print("    оригинал: %s" % show(original[at]))
            print("    движок  : %s" % show(engine[at]))
            return 1
    if len(original) != len(engine):
        print("  %s: ОТЛИЧАЕТСЯ по числу записей: оригинал %d, движок %d" % (label, len(original), len(engine)))
        for item in (original if len(original) > len(engine) else engine)[limit:]:
            print("    лишняя: %s" % show(item))
        return 1
    print("  %s: совпадает (%d записей)" % (label, len(original)))
    return 0


def only(flows, side):
    """Адреса пробы нет в захвате: единственный поток (по адресу сервера) этого захвата."""
    servers = {key[0] for key, _ in flows}
    print("  адреса пробы нет в захвате %s — взят единственный поток захвата" % side)
    return [flow for flow in flows if len(servers) == 1]


def main(argv):
    args = read_args(argv)
    client, udp, sni, sport, server = args["client"], args["udp"], args["sni"], args["sport"], args["server"]

    def read(path, every=False):
        """Потоки одного захвата; every — без отбора по адресу (для запасного пути)."""
        if udp:
            return udp_flows(path, client, None if every else server, sport)
        return tcp_flows(path, client, None if every else server, sni, sport)

    def indexed(flows):
        """(адрес сервера, порт, номер потока) -> пакеты; адрес не учитывается, когда
        поток узнаётся иначе (DNS может ответить иначе): по имени или по порту клиента."""
        out, seen = {}, {}
        for (address, port), body in flows:
            number = seen.get((address, port), 0) + 1
            seen[(address, port)] = number
            out[(b"" if (sni or sport or udp) else address, port, number)] = body
        return out

    a, b = read(args["original"]), read(args["engine"])
    if server and not a:
        a = only(read(args["original"], True), "оригинала")
    if server and not b:
        b = only(read(args["engine"], True), "движка")
    # Настоящий запрос и его случайные поля — из двух захватов той же пробы без перехватчика.
    judge, unchecked = Judge(None, set(), args["blobs"]), False
    if not all(args["base"]):
        unchecked = True
    else:
        bases = [read(path) for path in args["base"]]
        if all(len(base) == 1 for base in bases):
            judge = judge_of([base[0][1] for base in bases], args["blobs"], udp, args["burst"])
        if judge.real is None:
            print("  НЕ СВЕРЕНО: в захватах без перехватчика нет настоящего запроса — сверяется только раскладка и целые заготовки")
            unchecked = True

    left, right, differences = indexed(a), indexed(b), 0
    for key in sorted(set(left) | set(right), key=lambda key: ([int(x) for x in key[0]], key[1], key[2])):
        place = layout.dotted(key[0]) or ("порт клиента %d" % sport if sport else "по имени")
        if key not in left or key not in right:
            print("  %s (%s%s, поток %d) есть только у %s" % (
                "датаграммы" if udp else "поток", place, (" на порт %d" if udp else ":%d") % key[1], key[2],
                "оригинала" if key not in right else "движка"))
            differences += 1
            continue
        packets, packets2 = left[key], right[key]
        if udp:
            name = "датаграммы, %s, порт %d, поток %d" % (place, key[1], key[2])
            original, engine = udp_records(packets, judge), udp_records(packets2, judge)
        else:
            name = "%s:%d, поток %d: оригинал %d →, движок %d →" % (
                place, key[1], key[2], packets[0][1]["sport"], packets2[0][1]["sport"])
            original, engine = tcp_records(packets, args["burst"], judge), tcp_records(packets2, args["burst"], judge)
        differences += compare_lists(name, original, engine)
    if not differences:
        print("  ИТОГ: совпадает (%d потоков)%s" % (len(left), ", нагрузка сверена не полностью" if unchecked else ""))
        return 2 if unchecked else 0
    print("  ИТОГ: ОТЛИЧАЕТСЯ (потоков: оригинал %d, движок %d)" % (len(left), len(right)))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
