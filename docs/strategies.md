# Стратегии запрета 2.0.0: инвентаризация и перенос

Все 24 bat-файла сборки zapret-discord-youtube 2.0.0 перенесены в файлы стратегий движка (этап 11, подэтап 1, 03.12.2026), а 23 файла 1.10.4 удалены: каждый новый файл загружается, тест `tests/strategies.rs` держит это. Здесь — как перенесено (раздел «Перенос»), инвентаризация по самим файлам сборки и параметры zapret2, которые для этого понадобились. Параметры — как у `winws2.exe` v1.0.7.

Перенос файлов сделан раньше сверки воздействий: что уже исполняется как оригинал, а что только загружается, — в разделе «Состояние исполнения».

## Перенос

Файлы в `strategies/` — по одному на bat-файл сборки: `general.toml`, `general-alt.toml` … `general-alt14.toml`, `general-exp.toml`, `general-simple-fake.toml` (и `-alt`, `-alt2`), `general-fake-tls-auto.toml` (и `-alt` … `-alt4`). Рядом `zapret-discord-youtube-2.0.0.toml` — стратегия службы: команда `general.bat` с настройками, с которыми служба запрета 2.0.0 запускается по умолчанию. Отдельной команды службы, как в 1.10.4, в сборке нет.

Перенос делает конвертер, вручную файлы не правятся:

```
python -I tools/bundle2toml.py --bundle <папка сборки> --out strategies [--youtube-ws режим] [--game-filter off|all]
```

Нужна рабочая копия сборки, в которой уже есть `bin\` с заготовками: конвертер сверяет каждую заготовку с файлом, а её создаёт меню `service.bat`. Два ключа задают то, что в сборке выбирает это меню, — режим `Youtube WS` (по умолчанию `ws-disorder`) и игровой фильтр (по умолчанию `off`). Без ключей файлы не зависят от того, что настроено в рабочей копии; стратегия службы всегда пишется с настройками по умолчанию.

Режимы `--command "general.bat"` и `--profiles "general.bat"` файлов не пишут: первый выдаёт готовую командную строку оригинала — ею запускают `winws2.exe` в госте, чтобы снять оригинал под захватом ([`Capture-Original.ps1`](../stand/hyperv/Capture-Original.ps1)), второй — структуру команды для проверки.

Конвертер разбирает язык zapret2: склейку строк через `^`, подстановки из `service.bat` (`%GameFilterTCP%`, `%GameFilterUDP%`, `%YoutubeWSOptions%`, `%YoutubeWSProfile%`), шаблоны профилей (`--template`, `--import`), вид нагрузки и пределы, стоящие в профиле, аргументы функций, загрузку заготовок из `blobs.lua`. Самопроверка: каждый параметр команды должен быть учтён при записи файла. Параметр, которому конвертер не знает места, — ошибка, а не пропуск: новая версия сборки не должна теряться молча. Так же ошибка — неизвестная функция или аргумент, отрицание вида нагрузки (`~`) и `seqovl=<маркер>` у разреза в обратном порядке: движок этого не умеет, ни одна из 24 стратегий их не использует.

Как параметры zapret2 ложатся в файл стратегии:

| zapret2 | Стратегия движка |
|---|---|
| `--filter-tcp`, `--filter-udp` | `proto`, `ports` |
| `--filter-l7=a,b` | `l7 = [..]` |
| `--name` | `name` |
| `--hostlist`, `--hostlist-exclude`, `--ipset`, `--ipset-exclude` | те же имена без тире; `%LISTS%` отбрасывается — листы берутся из папки листов |
| `--hostlist-domains`, `--hostlist-exclude-domains` | те же имена |
| `--template`, `--import` | не переносятся: шаблон профиля разворачивается в каждый профиль, который его импортирует |
| `--lua-desync=функция:аргумент=…` | `[[profile.desync]]` с `action = "функция"` — по порядку команды; `_` в имени функции становится `-` (`quic_upgrade` → `quic-upgrade`, `wssize_first_retry` → `wssize-first-retry`) |
| `repeats` | `repeats` |
| `tcp_ts`, `tcp_seq`, `tcp_ack`, `tcp_ts_up`, `tcp_md5`, `ip_id` | `tcp-ts`, `tcp-seq`, `tcp-ack`, `tcp-ts-up`, `tcp-md5`, `ip-id` |
| `blob=имя` | `blob = "bin/<файл>.bin"` — файл берётся из `lua\blobs.lua` по имени переменной Lua; `fake_default_tls` — встроенный фейк `"!"`; `blob=имя:0x…` и `--lua-init=имя=string.rep(…)` — байты `0x…` |
| `tls_mod=rnd,dupsid,sni=…` | `tls-mod = ["rnd", "dupsid", "sni=…"]` |
| `pos=1,sld+1,midsld+1` | `split-pos = ["1", "sld+1", "midsld+1"]` |
| `seqovl=N`, `seqovl_pattern=имя` | `seqovl`, `seqovl-pattern` |
| `nofake1`–`nofake4` | `nofake = [номера]` |
| `host=…`, `midhost=…` | `hostfakesplit-host`, `midhost` |
| `increment`, `min`, `max`, `pattern` (у `udplen`) | те же имена |
| `wsize`, `scale` (у `wssize`) | те же имена |
| `payload` — у профиля и у самой функции | `payload` у каждого воздействия: пересечение двух списков и внутренней проверки функции («известные» без своего `payload`) |
| `--out-range`, `--in-range`, `dir=out` | `out-range`, `in-range`, `dir = "out"` — единственное направление, которое движок обрабатывает |
| `--ipcache-lifetime` | `ipcache-lifetime` |
| `--wf-tcp-out`, `--wf-udp-out` | не переносятся: фильтр в ядре движок строит сам из портов профилей; конвертер проверяет, что порты профилей покрыты |
| `--wf-tcp-empty=1`, `--ipcache-hostname=1`, `--lua-init=@…wssize…` | не переносятся: это режим `Youtube WS` — движок сам перехватывает пустые пакеты и SYN-ACK и заводит кэш адресов, когда в стратегии есть воздействие `wssize*` |

Числовая позиция разреза считается как в zapret2: `N` — после N байт запроса, без `pos` — после второго. У движка остались и свои ключи, которых в сборке нет: `fake-ttl`, `fake-len`, `fake-syndata`, `fakedsplit-pattern` (ключи командной строки).

Что перенесено не буквально:

- **Вид нагрузки и предел — у каждого воздействия.** В bat-файле `--payload`, `--out-range` и `--in-range` стоят посреди профиля и относятся к воздействиям после них. В файле каждое воздействие получает своё. С видом нагрузки у воздействия два фильтра. Фильтр экземпляра — пересечение текущего `--payload` профиля и собственного `payload` функции. Внутренняя проверка самой функции (`fake`, разрезы, `udplen`) читает только свой `payload`, без него берёт известные виды; у `send`, `syndata`, `wssize*` и `quic_upgrade` её нет. В файл пишется пересечение обоих и только то, что отличается от умолчания воздействия. Пустое пересечение даёт `payload = []` — воздействие загружается и никогда не исполняется. Так в EXP построен голос Discord: вторая тройка стоит под `--payload=unknown` без своего `payload`, а «неизвестно» с «известными» не пересекается. Это следует из Lua и из разбора команды оригиналом (в его журнале у экземпляра отдельно стоят собственные аргументы в скобках и фильтр `payload_type`); захватом не проверялось — проба голоса пуста. По той же причине сборка после `--payload=unknown` пишет функциям явный `payload=all`.
- **Игровой фильтр выключен.** Профили `GameFilter TCP` и `GameFilter UDP` стоят на порту 12, как у службы сборки по умолчанию, и ни на что не действуют. `--game-filter all` ставит им порты `1024-65535`. В файлах 1.10.4 эти профили были действующими: там выключенный фильтр означал порты `1024-65535`, а в 2.0.0 — порт 12.
- **`Youtube WS` включён.** В каждый файл внесён профиль `GooglevideoWS` в режиме `ws-disorder`; `--youtube-ws disabled` его убирает (остальные режимы меняют только воздействия на ClientHello). ALT5 единственный задаёт `--ipcache-lifetime=86400` — в файле это `ipcache-lifetime`.
- **Автолист.** В bat-файлах автохостлиста нет. Конвертер ставит `autolist = true` профилю `Domain TLS` — по имени — и пишет таблицу `[detector]`, как у движка. Это функция движка, а не сборки; в 2.0.0 профиль `Domain TLS` есть во всех 24 стратегиях, в том числе в ALT5.
- **Профиль без портов.** В EXP профиль `Domain Quic` отбирается только по `--filter-l7=quic`: порты в bat ограничивал фильтр в ядре (`--wf-udp-out`), а не профиль. В файле он получает `proto = "udp"` и любые порты — движок перехватывает для него все UDP-порты, оригинал — только порты своего фильтра в ядре. Расхождение оставлено и записано: датаграмма QUIC Initial к хосту из листа на другом порте получит воздействие только у движка.
- **Таблица `[update]`** — та же, что была у стратегии службы 1.10.4: базовый адрес репозитория запрета и пять распространяемых листов.

## Как устроены файлы

Каждый файл — одна команда `winws2.exe`: профили в порядке команды, воздействия — в порядке профиля. Профили во всех файлах одни и те же, различаются только воздействия:

| Имя | Отбор | Роль |
|---|---|---|
| GooglevideoWS | TCP 443, `googlevideo.com` | `Youtube WS`: подставные сбросы, правка окна, разрез по режиму |
| Domain Quic | UDP 443, хостлисты `list-general`, `list-general-user` минус исключения | QUIC по доменам |
| Discord Voice | UDP 19294–19344, 50000–50100, `l7=discord,stun` | голос Discord |
| Discord Media | TCP 2053, 2083, 2087, 2096, 8443, `discord.media` | медиа Discord |
| Youtube | TCP 443, `list-google` | YouTube |
| Domain TLS | TCP 80, 443, `list-general`, `list-general-user` минус исключения; ведёт автолист | остальные домены |
| IP Quic | UDP 443, `ipset-all` минус исключения | QUIC по адресам |
| IP TLS | TCP 80, 443, 8443, `ipset-all` минус исключения | веб по адресам |
| GameFilter TCP | TCP — порт игрового фильтра, `ipset-all` минус исключения, вид «все», предел | любой трафик TCP |
| GameFilter UDP | UDP — порт игрового фильтра, `ipset-all` минус исключения, вид «все», предел | любой трафик UDP |

Исключения — «минус исключения» — это ипсеты `ipset-exclude`, `ipset-exclude-user` и хостлисты `list-exclude`, `list-exclude-user`: шаблон `i` несёт первые, `h` импортирует его и добавляет вторые; профили по адресам импортируют `h`.

Отступления от этой схемы:

- **ALT5** — семь профилей: нет Discord Media, Youtube и IP TLS, зато Domain TLS берёт их порты (80, 443, 2053, 2083, 2087, 2096, 8443) и хостлист `list-google`.
- **ALT9, ALT13 и EXP** — одиннадцать профилей: между Discord Media и Youtube стоит ещё `Googlevideo` с тем же отбором, что у `GooglevideoWS` (TCP 443, `googlevideo.com`). Пока `Youtube WS` включён, этот профиль не выигрывает ни одного потока: отбор одинаков, а `GooglevideoWS` стоит раньше. В оригинале так же — выигрывает первый подошедший профиль. Профиль работает только при `--youtube-ws disabled`.
- **EXP** — `Domain Quic` без портов (см. выше), у Discord Voice третий вид отбора `unknown` и воздействия в две группы по виду нагрузки.

Профиль GameFilter TCP повторяет воздействия доменов и веба по адресам, разложенные по группам вида нагрузки: ClientHello, запрос HTTP, «неизвестно». Для «неизвестно» во многих файлах стоит своя пара — как правило, `tls_sferum` с правкой `rnd,sni=…`; в таблицах эта группа не показана. GameFilter UDP — фейки `ACTIVE_GAME`. Предел у обоих — от `-n2` до `-n5`.

Заготовки, которые называют стратегии, — по именам из `blobs.lua`:

| Имя в Lua | Файл в `bin\` | Имя в Lua | Файл в `bin\` |
|---|---|---|---|
| `quic_google` | `quic_initial_www_google_com.bin` | `stun`, `stun2` | `stun.bin`, `stun2.bin` |
| `quic_google2`, `quic_google3` | `…_www_google_com_2.bin`, `…_3.bin` | `tls_google`, `tls_google2`, `tls_google3` | `tls_clienthello_www_google_com.bin`, `…_2.bin`, `…_3.bin` |
| `quic_rutube` | `quic_initial_rutube_ru.bin` | `tls_sferum` | `tls_clienthello_www_sferum_ru.bin` |
| `quic_4pda` | `quic_initial_4pda_to.bin` | `tls_4pda` | `tls_clienthello_4pda_to.bin` |
| `ACTIVE_DISCORD` | `ACTIVE_DISCORD_UDP.bin` | `tls_sochi_park` | `tls_clienthello_sochi_park.bin` |
| `ACTIVE_GAME` | `ACTIVE_GAME_UDP.bin` | `fake_default_tls` | встроенный фейк `!` |

Кроме них встречаются байты прямо в команде: `0x00000000` (четыре нуля), `0x0f`, 256 нулей (`zero256`).

## Параметры воздействий по файлам

Обозначения: **разрез** — `multisplit`, части по порядку; **обратный разрез** — `multidisorder`, части с последней; в скобках — позиции, шаблон и перекрытие. **Разрез с фейками** — `fakedsplit`, **разрез по имени** — `hostfakesplit`. **Встроенный** — встроенный фейк с правкой `rnd,dupsid,sni=www.google.com` (другое имя оговорено). `×N` — повторы; без него — один. **`ts` −600000** — дурение по таймштампу, **номер 2 / −66000** — дурение по номеру (`tcp_seq` / `tcp_ack`), **поднятый** — дурение с поднятым таймштампом.

Медиа Discord, YouTube и Googlevideo; домены и веб по адресам (Domain TLS и IP TLS — если не сказано иного, воздействия в них одинаковы):

| Файл | Discord Media · Youtube · Googlevideo | Domain TLS · IP TLS |
|---|---|---|
| general | разрез 1 (`tls_google`, 681); в Youtube `ip_id=zero` | разрез 1 (`tls_4pda`, 568) |
| ALT | Discord Media: встроенный ×5, разрез с фейками `1,sld+1,midsld+1`, `nofake=4`; Youtube: то же с фейком ×6 и перекрытием 620; `ts` −600000, `ip_id=zero` | `stun2` ×6, `tls_google2` ×6, разрез с фейками ×6; `tls_sferum` ×6, разрез с фейками ×6 (`http_req`); `ts` −600000 |
| ALT2 | разрез 2 (`tls_google`, 652); в Youtube `ip_id=zero` | разрез 2 (`tls_google`, 652) |
| ALT3 | Discord Media: встроенный, разрез по имени `www.google.com`; Youtube: то же с `ip_id=zero`; `ts` −600000 | встроенный (`sni=ya.ru`), разрез по имени `ya.ru`; `tls_sferum`, разрез по имени `ya.ru` (`http_req`); `ts` −600000 |
| ALT4 | Discord Media: `tls_google` ×6, разрез 2; Youtube: 4 нуля ×11, `tls_google3` ×6 с правкой, разрез `1,sld,sld+3,endhost-1` (`tls_google3`, 600); номер 1000 / −66000, поднятый, `ip_id=zero` | `stun` ×6, `tls_google` ×6, разрез 2; `tls_sferum` ×6, разрез 2 (`http_req`); номер 1000 / −66000, поднятый |
| ALT5 | профилей нет | только Domain TLS: `syndata`, `tls_google3` ×7 с правкой, `stun2` ×3, обратный разрез `1,midsld`; номер −10000 / −66000, `ip_id=zero` |
| ALT6 | разрез 1 (`tls_google`, 681); в Youtube `ip_id=zero` | разрез 1 (`tls_google`, 681) |
| ALT7 | разрез `2,sld+2,midsld+2,endhost-3` (`tls_google3`, 600); в Youtube `ip_id=zero` | Domain TLS: тот же разрез; IP TLS: только `syndata` |
| ALT8 | встроенный ×6; номер 2 / −66000, поднятый; в Youtube `ip_id=zero` | то же; `tls_sferum` ×6 (`http_req`) |
| ALT9 | Discord Media: разрез по имени `www.google.com` ×4; Youtube: то же с `ip_id=zero`; Googlevideo: 4 нуля ×11, обратный разрез `1,sld+2,midsld+2,endhost-3`, `ip_id=zero` | разрез по имени `ozon.ru` ×4; `ts` −600000, в Domain TLS ещё дурение подписью |
| ALT10 | `tls_google` ×6; в Youtube `ip_id=zero`; `ts` −600000 | `stun` ×6, `tls_4pda` ×6; `tls_sferum` ×6 (`http_req`); `ts` −600000 |
| ALT11 | Discord Media: `tls_google` ×8, разрез 1 (`tls_google`, 681); Youtube: 4 нуля ×7, встроенный ×6 — с номером −10000 / −66000, разрез `sld,sld+3,endhost-1` (`tls_google3`, 600); `ts` −600000, в Youtube `ip_id=zero` | `stun2` ×8, `tls_sferum` ×8, разрез 1 (`tls_sferum`, 661); `tls_sferum` ×8 (`http_req`), разрез тот же; `ts` −600000 |
| ALT12 | Discord Media: как ALT11; Youtube: разрез по имени `www.google.com`, `ts` −600000, `ip_id=zero` | как ALT11 |
| ALT13 | Discord Media: `tls_google` ×7, разрез 1 (`tls_google`, 681); Youtube: разрез по имени `www.google.com` с `midhost=midsld-1` ×4; Googlevideo: 4 нуля ×11, `tls_sochi_park` ×4 с правкой, разрез `1,sld+2,midsld+2,endhost-3` (`tls_google2`, 717); `ip_id=zero`, `ts` −600000 | `tls_sochi_park` ×5, `stun2` ×5, разрез по имени `mail.ru` ×5; `tls_sochi_park` ×5 (`http_req`), разрез по имени `mail.ru` ×5; `ts` −600000 |
| ALT14 | Discord Media: 4 нуля ×11, встроенный ×7, обратный разрез `1,midsld`; Youtube: то же с обратным разрезом `1,sld+2,midsld+2,endhost-3`; номер −10000 / −66000, `ip_id=zero` | `stun2` ×3, `tls_sochi_park` ×6, обратный разрез `1,midsld` — один вид `tls_client_hello,http_req`; номер −10000 / −66000 |
| EXP | Discord Media: `tls_google` ×8, разрез 1 (`tls_google`, 681); Youtube: разрез по имени `www.google.com`; Googlevideo: 4 нуля ×11, `tls_sferum` ×4 с правкой, разрез `2,sld+2,midsld+2,endhost-3` (`tls_google2`, 717); `ip_id=zero`, `ts` −600000 | `tls_sferum` ×4, разрез 1 (`stun2`, 480); `ts` −600000; в IP TLS исключение `fonts.googleapis.com` |
| SIMPLE FAKE | Discord Media: `tls_google` ×6; Youtube: разрез по имени `www.google.com`, `ip_id=zero`; `ts` −600000 | `tls_google` ×6; `tls_sferum` ×6 (`http_req`); `ts` −600000 |
| SIMPLE FAKE ALT | `tls_google` ×6; номер 2 / −66000, поднятый; в Youtube `ip_id=zero` | то же; `tls_sferum` ×6 (`http_req`) |
| SIMPLE FAKE ALT2 | `tls_google` ×6; в Youtube `ip_id=zero`; `ts` −600000 | `stun2` ×6; `tls_sferum` ×6 (`http_req`); `ts` −600000 |
| FAKE TLS AUTO | Discord Media: 4 нуля ×11, встроенный ×11, обратный разрез `1,midsld`; Youtube: то же с `ip_id=zero`; номер −10000 / −66000 | то же; `tls_sferum` ×11 (`http_req`) |
| FAKE TLS AUTO ALT | Discord Media: встроенный ×8, разрез с фейками `1,sld+2,midsld-1` ×8, `nofake=4`; Youtube: впереди 4 нуля ×5, `ip_id=zero`; номер 2 / −66000, поднятый | то же; `tls_sferum` ×8 (`http_req`) |
| FAKE TLS AUTO ALT2 | Discord Media: встроенный ×8, разрез 1 (`tls_google`, 681); Youtube: `ip_id=zero`; номер 10⁷ / −66000 | то же; `tls_sferum` ×8 (`http_req`) |
| FAKE TLS AUTO ALT3 | Discord Media: `0x0f` ×11, встроенный ×8, разрез `1,midsld-1,endhost-1` (`tls_google2`, 717); Youtube: встроенный ×7, `ip_id=zero`; `ts` −600000 | то же; `tls_sferum` ×8 (`http_req`); `ts` −600000 |
| FAKE TLS AUTO ALT4 | Discord Media: 4 нуля ×6, встроенный ×5, разрез `sld,sld+3,endhost-1` (`tls_google3`, 600); номер −10000 / −66000, `ip_id=zero` | 4 нуля ×11, встроенный ×11, обратный разрез `1,midsld`; `tls_sferum` ×11 (`http_req`); номер −10000 / −66000 |

QUIC, голос Discord и игровой фильтр (`×N` без имени — заготовка `quic_google`, а в колонке GameFilter UDP — `ACTIVE_GAME`):

| Файл | Domain Quic · IP Quic | Discord Voice | GameFilter TCP: предел | GameFilter UDP |
|---|---|---|---|---|
| general | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | `ACTIVE_GAME` ×12, −n2 |
| ALT | `quic_google2` ×4, `quic_google3` ×1, копия запроса · ×6 | `ACTIVE_DISCORD` ×6, `quic_google2` ×3 | −n4 | ×12, −n3 |
| ALT2 | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | ×12, −n2 |
| ALT3 | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n4 | ×10, −n4 |
| ALT4 | `quic_google2` ×2, `quic_google3` ×1, длина датаграммы · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | ×10, −n2 |
| ALT5 | `quic_google2` ×5, `quic_google3` ×1, длина датаграммы · ×6 | `ACTIVE_DISCORD` ×6, `quic_google3` ×1 | −n4: `syndata`, обратный разрез 2 | ×14, −n3 |
| ALT6 | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | ×12, −n2 |
| ALT7 | `quic_google` ×6, переход на QUIC 2 · ×6 | `ACTIVE_DISCORD` ×6 | −n4: только `syndata` | ×12, −n2 |
| ALT8 | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | ×12, −n2 |
| ALT9 | `quic_google2` ×4, `quic_google3` ×1, копия запроса — с `ip_id=zero` · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | ×12, −n2 |
| ALT10 | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | ×12, −n2 |
| ALT11 | `quic_google2` ×4, `quic_google3` ×1, длина датаграммы · ×11 | `ACTIVE_DISCORD` ×6 | −n4 | ×10, −n4 |
| ALT12 | ×11 · ×11 | `stun` ×3 и `ACTIVE_DISCORD` ×3, `ACTIVE_DISCORD` ×3 | −n4 | ×10, −n4 |
| ALT13 | `quic_google` ×5, переход на QUIC 2 · ×11 | `ACTIVE_DISCORD` ×5 | −n4 | ×10, −n4 |
| ALT14 | `quic_google2` ×6, `quic_google3` ×1, длина датаграммы · то же | `quic_google2` ×5, `ACTIVE_DISCORD` ×2 | −n4 | ×10, −n4 |
| EXP | `quic_google2` ×4, `quic_google3` ×1, копия запроса — с `ip_id=zero`; профиль без портов · ×11 | `quic_google2` ×6, `quic_google3` ×1, длина датаграммы; те же три с пустым фильтром видов | −n4 | `quic_4pda` ×5, `ACTIVE_GAME` ×5, −n4 |
| SIMPLE FAKE | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n4 | ×12, −n3 |
| SIMPLE FAKE ALT | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n3 | ×10, −n2 |
| SIMPLE FAKE ALT2 | ×6 · ×6 | `ACTIVE_DISCORD` ×6 | −n5 | ×12, −n3 |
| FAKE TLS AUTO | `quic_google2` ×2, `quic_google3` ×1, длина датаграммы с узором `0x00000000` · ×11 | `ACTIVE_DISCORD` ×6, `quic_google2` ×3 | −n4 | ×10, −n2 |
| FAKE TLS AUTO ALT | `quic_google2` ×3, `quic_google3` ×2, копия запроса — с `ip_id=zero` · ×11 | `ACTIVE_DISCORD` ×6 | −n3 | ×10, −n2 |
| FAKE TLS AUTO ALT2 | ×11 · ×11 | `ACTIVE_DISCORD` ×6 | −n3 | ×10, −n2 |
| FAKE TLS AUTO ALT3 | `quic_rutube` ×5, переход на QUIC 2 · ×11 | `ACTIVE_DISCORD` ×6 | −n4 | ×10, −n3 |
| FAKE TLS AUTO ALT4 | `quic_rutube` ×5, переход на QUIC 2 · ×11 | `ACTIVE_DISCORD` ×6, `quic_google2` ×3, `quic_google3` ×1 | −n4 | ×10, −n2 |

Воздействия профиля `GooglevideoWS` во всех файлах одни и те же, от режима зависит только последнее: `wssize-first-retry` и `wssize-compensate` с `in-range = "-s1"`, `wssize` с окном 1 и множителем 1, затем на ClientHello — `multidisorder:pos=1,midsld-1` (`ws-disorder`, `ip_id=zero`). В `ws-fake` впереди идут пять фейков по 4 нуля с номером −10000 / −66000, а разрез — `1,midsld`; в `ws-disorder2` разрез — `1,sld+2,midsld+2,endhost-3`.

## Состояние исполнения

Раскладка сверена с Lua и со снимками оригинала (04.12.2026, `stand/README.md`, «Сверка раскладки движка со снимками оригинала»): девятнадцать снимков — general, ALT, FAKE TLS AUTO, ALT4, ALT7, ALT8, ALT13, EXP — тест `src/worker/wire.rs` повторяет побайтово. Пятнадцать из них — один запрос и провод на него, четыре — поток датаграмм через решающий: пределы игрового фильтра и ClientHello в двух Initial.

Режим `Youtube WS` сверен потоками (05.12.2026, `stand/wire/youtube_ws.py`): три снимка — `ws-fake`, `ws-disorder`, `ws-disorder2` — по два соединения к одному адресу, от SYN до RST. Каждый входной пакет проходит через решающий, всё отправленное сверяется со снимком: подставной сброс первого соединения, окно и множитель во втором, разрез ClientHello, умноженные окна в ACK, данных и FIN.

Исполняются:

- `fake` — заготовки, встроенный фейк с правками, дурение по таймштампу, по номеру, с поднятым таймштампом, режим `ip_id`, повторы;
- `multisplit` и `multidisorder` — позиции, перекрытие с шаблоном, разрез собранного из сегментов запроса (части после первой отбрасываются);
- `fakedsplit` с `nofake`, `hostfakesplit` с `midhost` (на частях собранного запроса после первой не действуют — так в Lua);
- `send` — копия запроса с дурением воздействия, без своего `ip_id` — с номером оригинала; запрос проходит вслед за ней; у собранного из частей запроса своя копия у каждой части;
- `udplen` — датаграмма уходит длиннее на `increment` байт (узор по кругу, без узора — нулями) или короче, если её длина в пределах `min`–`max`; заменяет оригинал, заголовки и `ip_id` — оригинала; меняет каждую часть собранного запроса;
- `quic-upgrade` — за Initial первой версии уходит Initial второй версии с теми же DCID и SCID и нулями до 1200 байт; запрос проходит;
- `wssize`, `wssize-compensate`, `wssize-first-retry` — режим `Youtube WS`: подставной сброс первого ClientHello к новому адресу (не больше 8 на адрес и порт за 10 с), окно и множитель в SYN, окно 1 до первых данных, умноженные окна после них; профиль по кэшу адресов подбирается уже на SYN нового соединения;
- `syndata` — по журналу оригинала (какой профиль берёт SYN); снимка с SYN нет, проверен тестами на синтетическом рукопожатии.

Цепочка — по порядку; вид нагрузки и предел — у каждого воздействия. Ничего не остаётся в состоянии «только загружается».

Расхождения с оригиналом, оставленные после подэтапа 5 (живое сравнение 05.12.2026 по 24 стратегиям нашло два и устранило: `send` на частях собранного запроса и выравнивание после опции подписи):

- Намеренно: без опции Timestamps фейк с дурением по таймштампу движок не отправляет, оригинал отправляет без сдвига.
- MSS сервера движок берёт из SYN-ACK только в стратегии с правкой окна. В остальных SYN-ACK не перехватывается: длинные части режутся по MSS клиента, а оригинал — по меньшему из MSS клиента и сервера.
- Режим `disabled` снятым потоком не сверен: захвата оригинала с выключенным `Youtube WS` нет. Что без правки окна движок не перехватывает пустые пакеты — проверено тестом решающего.

## Проверка

`cargo test --test strategies` — все 25 файлов загружаются на заглушках: имена и порядок профилей, порт 12 у профилей игрового фильтра, захват порта 443 по TCP и UDP, автолист на `Domain TLS`, файлы попарно различны, стратегия службы совпадает с `general` по описанию. `cargo test` целиком — разбор языка и исполнения на синтетических запросах и повтор снимков оригинала: двадцать одна раскладка и три потока `Youtube WS` (`src/worker/wire.rs`).

С настоящими листами и заготовками: `rabz filters --strategy <файл>` из папки, где рядом лежат `bin\` и `lists\` сборки (03.12.2026: 25 из 25).

Что стратегии дают на этом провайдере в госте, измерено 05.12.2026 живым сравнением с оригиналом: раскладка движка совпадает с оригиналом во всех пробах по 24 стратегиям, исходы целей (открылась ли) — в `stand/README.md`, раздел «Живое сравнение с оригиналом, тестер и архив 2.0.0». Результаты 1.10.4 — там же, раздел «Стратегии сборки в госте: 29.11.2026».
