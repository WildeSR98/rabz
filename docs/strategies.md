# Инвентаризация стратегий запрета 1.10.4

Что нужно движку, чтобы перенести все 22 bat-файла сборки zapret-discord-youtube 1.10.4 в файлы стратегий (этап 6 плана). Инвентаризация 29.11.2026 — по самим файлам сборки, параметры — как у `winws.exe` (ядро zapret 72.9).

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

## Чего не хватает движку

| Возможность zapret | Где встречается | Что делает по документации |
|---|---|---|
| `fakedsplit`, `fakedsplit-pattern` | ALT | разрез с подменой начала шаблоном |
| `hostfakesplit`, `hostfakesplit-mod=host=…[,altorder=1]` | ALT3, ALT9, ALT12, ALT13, SIMPLE FAKE, EXP | разрез по чужому имени хоста |
| `multidisorder`, `split-pos=1,midsld` | FAKE TLS AUTO, ALT5 | сегменты не по порядку |
| `syndata` | ALT5, ALT7 | данные в пакете SYN |
| Именованные позиции разреза: `midsld`, `sniext+1` | FAKE TLS AUTO, ALT7 | разрез по структуре ClientHello |
| Дурение `badseq` с `badseq-increment` (2, 1000, 10⁷), `md5sig`, список `ts,md5sig` | ALT4, SIMPLE FAKE ALT, FAKE TLS AUTO…, ALT8, ALT9 | фейк с неверным номером последовательности |
| `fake-tls-mod`: `none`, `rnd`, `dupsid`, `sni=…` | ALT3, ALT8, FAKE TLS AUTO… | правка заготовки под запрос |
| Заготовки `0x…` и `!` | FAKE TLS AUTO | байты прямо в параметре; автофейк |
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
