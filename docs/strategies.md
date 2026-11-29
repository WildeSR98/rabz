# Стратегии запрета 1.10.4: инвентаризация и перенос

Все 22 bat-файла сборки zapret-discord-youtube 1.10.4 перенесены в файлы стратегий движка (этап 6 плана, 29.11.2026): каждый загружается, тест `tests/strategies.rs` держит это. Здесь — как перенесено (раздел «Перенос»), инвентаризация по самим файлам сборки и параметры zapret, которые для этого понадобились. Параметры — как у `winws.exe` (ядро zapret 72.9).

## Перенос

Файлы в `strategies/`: `general.toml`, `general-alt.toml` … `general-alt13.toml`, `general-exp.toml`, `general-simple-fake.toml` (и `-alt`, `-alt2`), `general-fake-tls-auto.toml` (и `-alt`, `-alt2`, `-alt3`) — по одному на bat-файл. Рядом остаётся `zapret-discord-youtube-1.10.4.toml` — стратегия, воспроизводящую службу zapret на машине разработки; она не совпадает ни с одним bat-файлом (см. ниже).

Перенос делает конвертер, вручную файлы не правятся:

```
python -I tools/bundle2toml.py --bundle <папка сборки> --out strategies
```

Он разбирает команду `winws.exe` из каждого `general*.bat` и пишет TOML. Неизвестный параметр — ошибка: новая версия сборки не должна терять параметры молча. После разбора конвертер сверяет каждый профиль с командой: число листов совпадает, явные заготовки стоят в том же порядке.

Как параметры zapret ложатся в файл стратегии:

| zapret | Стратегия движка |
|---|---|
| `--filter-tcp`, `--filter-udp` | `proto`, `ports` |
| `--filter-l3=ipv4` | `l3 = "ipv4"` |
| `--filter-l7=a,b` | `l7 = [..]` |
| `--hostlist`, `--hostlist-exclude`, `--ipset`, `--ipset-exclude` | те же имена без тире; `%LISTS%` отбрасывается — листы берутся из папки листов |
| `--hostlist-domains`, `--hostlist-exclude-domains` | те же имена |
| `--dpi-desync=fake,multisplit` | `mode = ["fake", "multisplit"]`; `syndata` первым — тоже в `mode` |
| `--dpi-desync-repeats` | `repeats` |
| `--dpi-desync-fake-tls=…` (и остальные заготовки) | `fake-tls = ["bin/…"]`; `%BIN%` → `bin/`; `0x…` и `!` — как есть |
| `--dpi-desync-fake-tls-mod` | `fake-tls-mod` |
| `--dpi-desync-split-pos`, `-split-seqovl`, `-split-seqovl-pattern` | `split-pos`, `seqovl`, `seqovl-pattern` |
| `--dpi-desync-fakedsplit-pattern` | `fakedsplit-pattern` |
| `--dpi-desync-hostfakesplit-mod=host=…,altorder=1` | `hostfakesplit-host`, `hostfakesplit-altorder = true` |
| `--dpi-desync-fooling`, `--dpi-desync-badseq-increment` | `fooling`, `badseq-increment` |
| `--dpi-desync-any-protocol`, `--dpi-desync-cutoff`, `--ip-id` | `any-protocol`, `cutoff`, `ip-id` |
| `--wf-tcp`, `--wf-udp` | не переносятся: перехват в ядре движок строит сам из портов профилей |

Что перенесено не буквально:

- **Умолчания zapret записаны явно.** Без своего фейка `winws` шлёт встроенный ClientHello с правками `rnd,rndsni,dupsid`, а для HTTP — встроенный запрос к `www.iana.org`. Движок в таком случае отправляет копию запроса, поэтому конвертер пишет `fake-tls = ["!"]`, `fake-tls-mod = ["rnd", "rndsni", "dupsid"]` и `fake-http = ["!"]` сам. Фейк, заданный файлом, правок не получает — как в zapret.
- **`fake-tls-mod` относится к последней заготовке** — так работает `--dpi-desync-fake-tls-mod`: он меняет последний заданный фейк. В FAKE TLS AUTO правки достаются встроенному фейку, а не четырём нулям перед ним.
- **Автолист.** В bat-файлах автохостлиста нет. Конвертер добавляет его туда же, где он в стратегии службы: профиль общих доменов ведёт автолист (`autolist = true`), таблица `[detector]` — как у службы. Это функция движка, а не сборки; у `general (ALT5)` профиля общих доменов нет — там автолиста нет.
- **Профиль только с протоколом** (EXP, первый: `--filter-l7=quic` без портов) получает `proto = "udp"` и любые порты: порты в bat ограничивал только фильтр в ядре.
- **Игровой фильтр.** `%GameFilterTCP%` и `%GameFilterUDP%` подставлены как `1024-65535` — значение при выключенном фильтре. Включённый фильтр сужает порты игры — для движка это другая правка портов в файлах.
- **Таблица `[update]`** — та же, что у стратегии службы.

Чего zapret делает иначе (движок сознательно не повторяет):

- **Поток без имени хоста.** В zapret `hostlist-exclude` проверяется только когда имя известно, и профиль веба по адресам (№ 7) берёт такой поток сам — но без «любого протокола» пропускает его без воздействия. В движке профиль с хостлистом не подходит потоку без имени, и поток достаётся следующему — «любому протоколу TCP» (№ 8), который его обрабатывает. Касается только запросов без имени хоста на портах 80, 443 и 8443.

Проверка после изменения конвертера: `cargo test --test strategies` (все 23 файла загружаются на заглушках) и прогон `rabz filters --strategy … --lists <листы сборки>` по каждому файлу из папки, где рядом лежит `bin\` сборки, — с настоящими листами и заготовками (29.11.2026: 23 из 23).

Что стратегии дают на этом провайдере — в `stand/README.md`, раздел «Стратегии сборки в госте»: в госте Discord открывается под 12 стратегиями из 13 проверенных, YouTube — под 6; разрез ClientHello без фейков провайдер сбрасывает и у незаблокированного хоста (захват в госте). С оригиналом сверена только стратегия службы.

## Как устроены файлы

Каждый файл — одна команда `winws.exe`: `--wf-tcp` и `--wf-udp` (порты для фильтра в ядре) и девять профилей через `--new`. Исключение — `general (ALT5).bat`: в нём шесть профилей. Двадцать третий файл, `service.bat`, стратегией не является: это меню сборки и установка службы.

Профили во всех файлах (кроме ALT5) — одни и те же девять, различаются только воздействия:

| № | Отбор | Роль |
|---|---|---|
| 1 | UDP 443, хостлисты `list-general`, `list-general-user` минус исключения | QUIC по доменам |
| 2 | UDP 19294–19344, 50000–50100, `l7=discord,stun` | голос Discord |
| 3 | TCP 2053, 2083, 2087, 2096, 8443, `hostlist-domains=discord.media` | медиа Discord |
| 4 | TCP 443, `list-google`, `ip-id=zero` | YouTube |
| 5 | TCP 80, 443, `list-general`, `list-general-user` минус исключения | остальные домены |
| 6 | UDP 443, `ipset-all` минус исключения | QUIC по адресам |
| 7 | TCP 80, 443, 8443, `ipset-all` минус исключения | веб по адресам |
| 8 | TCP `%GameFilterTCP%`, `ipset-all`, `ipset-exclude`, любой протокол | любой протокол TCP |
| 9 | UDP `%GameFilterUDP%`, `ipset-all`, `ipset-exclude`, любой протокол | любой протокол UDP |

`%GameFilterTCP%` и `%GameFilterUDP%` задаёт `service.bat`: при выключенном игровом фильтре это `1024-65535`, при включённом — диапазон портов игры из `utils\game_filter.enabled`. В стратегиях движка — `1024-65535`.

Профили 1, 2, 6 и 9 почти во всех файлах одинаковы: QUIC — `fake` с `quic_initial_www_google_com` (6 или 11 повторов), голос — `fake` ×6, UDP любой протокол — `fake` ×10–12 с `ACTIVE_GAME_UDP`. Отличия: в EXP профиль 2 берёт ещё и `l7=unknown`, а профиль 1 — `l7=quic`.

`general.bat` из папки сборки не совпадает с командной строкой службы, работающей на машине разработки (там повторы 8, перекрытие 664 и дурение `ts`): файл `zapret-discord-youtube-1.10.4.toml` воспроизводит службу, а не этот bat-файл.

## Чего не хватало движку

Всё из таблицы сделано 29.11.2026; понятия — в словаре ([CONTEXT.md](../CONTEXT.md)): разрез в обратном порядке, разрез с фейками, разрез по имени хоста, SYN с данными, маркер, дурение по номеру, дурение подписью, встроенный фейк, правка фейка.

| Возможность zapret | Где встречается | Что делает по документации |
|---|---|---|
| `fakedsplit`, `fakedsplit-pattern` | ALT | разрез с подменой начала шаблоном |
| `hostfakesplit`, `hostfakesplit-mod=host=…[,altorder=1]` | ALT3, ALT9, ALT12, ALT13, SIMPLE FAKE, EXP | разрез по чужому имени хоста |
| `multidisorder`, `split-pos=1,midsld` | FAKE TLS AUTO, ALT5 | сегменты не по порядку |
| `syndata` | ALT5, ALT7 | данные в пакете SYN |
| Именованные позиции разреза: `midsld`, `sniext+1` | FAKE TLS AUTO, ALT7 | разрез по структуре ClientHello |
| Дурение `badseq` с `badseq-increment` (2, 1000, 10⁷), `md5sig`, список `ts,md5sig` | ALT4, SIMPLE FAKE ALT, FAKE TLS AUTO…, ALT8, ALT9 | фейк с неверным номером последовательности |
| `--dpi-desync-fake-tls-mod`: `none`, `rnd`, `rndsni`, `dupsid`, `sni=…` | ALT3, ALT8, FAKE TLS AUTO… | правка заготовки под запрос |
| Заготовки `0x…` и `!` | FAKE TLS AUTO; `!` ещё там, где zapret подставляет свой фейк | байты прямо в параметре; автофейк |
| `filter-l3=ipv4` | ALT5 | отбор по версии IP |
| `hostlist-exclude-domains=…` | EXP | исключение по домену без файла |
| `l7=quic`, `l7=unknown` | EXP | отбор по протоколу прикладного уровня |
| Профиль без листов, только с `ipset-exclude` | ALT5 | — |

Уже есть: `fake`, `multisplit` (позиции, перекрытие, шаблон), дурение `ts`, `ip-id`, любой протокол, предел, хостлисты, ипсеты, листы исключений, `hostlist-domains`, `l7=discord,stun`, заготовки TLS, HTTP, QUIC, Discord, STUN, неизвестного протокола.

## Параметры воздействий по файлам

Профили 3–5 и 7–8; в скобках — чем профиль 5 и 7 отличаются от 3 и 4. Общие для профиля величины: повторов `repeats`, если не сказано иного.

| Файл | Профили 3, 4, 5, 7, 8 |
|---|---|
| general | `multisplit`, перекрытие 568, позиция 1, шаблон `4pda_to`; без фейка и повторов |
| ALT | `fake,fakedsplit`, шаблон `0x00`, повторы 6, `ts` |
| ALT2 | `multisplit`, перекрытие 652, позиция 2, шаблон `www_google_com`; без фейка и повторов |
| ALT3 | `fake,hostfakesplit`, `host=www.google.com` (в 5, 7, 8 — `ya.ru`), `altorder=1`, `ts`, `fake-tls-mod=rnd,dupsid,sni=…` |
| ALT4 | `fake,multisplit` без перекрытия, повторы 6, `badseq` с инкрементом 1000 |
| ALT5 | 3: TCP 80–8443, `l3=ipv4`, только `ipset-exclude`, `syndata,multidisorder`; 4: TCP `%GameFilterTCP%` по ипсету, `syndata,multidisorder`, любой протокол, предел `n4` |
| ALT6 | `multisplit`, перекрытие 681, позиция 1, шаблон `www_google_com`; без фейка и повторов |
| ALT7 | 3–5: `multisplit`, позиция `2,sniext+1`, перекрытие 679; 7, 8: `syndata` (в 8 — любой протокол, предел `n4`) |
| ALT8 | `fake`, `fake-tls-mod=none`, повторы 6, `badseq` с инкрементом 2 |
| ALT9 | `hostfakesplit`, `host=www.google.com` (в 5, 7, 8 — `ozon.ru`), повторы 4, `ts` (в 5 — `ts,md5sig`) |
| ALT10 | `fake`, повторы 6, `ts`, заготовки `stun` и `4pda_to` (в 3 — только `4pda_to`, `fake-tls-mod=none`) |
| ALT11 | `fake,multisplit`, повторы 8, `ts`: 3, 4 — перекрытие 681 с шаблоном `www_google_com`; 5, 7, 8 — перекрытие 664 с шаблоном `www_sferum_ru`, заготовки `stun2` и `www_sferum_ru` |
| ALT12 | как ALT11 в 3, 5, 7, 8; в 4 — `hostfakesplit`, `host=www.google.com`, `ts` |
| ALT13 | 3: `fake,multisplit`, повторы 7, перекрытие 681; 4: `hostfakesplit`, `host=www.google.com`; 5, 7, 8: `fake,hostfakesplit`, `host=mail.ru`, `altorder=1`, повторы 5, заготовки `sochi_park` и `stun2` |
| EXP | 3: `fake,multisplit`, перекрытие 681, повторы 8; 4: `hostfakesplit`, `host=www.google.com`; 5, 7: перекрытие 480, шаблон `stun2`, повторы 4; 8: перекрытие 664, повторы 8; в 7 — `hostlist-exclude-domains=fonts.googleapis.com` |
| SIMPLE FAKE | 3: `fake`, повторы 6, `ts`; 4: `hostfakesplit`, `host=www.google.com`, `ts`; 5, 7, 8: `fake`, повторы 6, `ts` |
| SIMPLE FAKE ALT | `fake`, повторы 6, `badseq` с инкрементом 2 |
| SIMPLE FAKE ALT2 | `fake`, повторы 6, `ts`, заготовки `stun2` и `www_sferum_ru` |
| FAKE TLS AUTO | `fake,multidisorder`, позиция `1,midsld`, повторы 11, `badseq`, заготовки `0x00000000` и `!`, `fake-tls-mod=rnd,dupsid,sni=www.google.com` |
| FAKE TLS AUTO ALT | `fake,fakedsplit`, позиция 1, повторы 8, `badseq` с инкрементом 2, `fake-tls-mod=rnd,dupsid,sni=…` |
| FAKE TLS AUTO ALT2 | `fake,multisplit`, перекрытие 681, позиция 1, повторы 8, `badseq` с инкрементом 10⁷, `fake-tls-mod=rnd,dupsid,sni=…` |
| FAKE TLS AUTO ALT3 | `fake,multisplit`, перекрытие 681, позиция 1, повторы 8, `ts`, `fake-tls-mod=rnd,dupsid,sni=…` |
