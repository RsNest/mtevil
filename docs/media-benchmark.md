# Локальный media benchmark и симуляция плохого соединения

Документ описывает воспроизводимый локальный стенд для длительной потоковой передачи, медленных клиентов, остановки сервера и эмуляции плохого соединения. Публичные серверы Telegram, реальная сеть, VPS и Docker не используются: весь трафик идёт по loopback между клиентским harness, дочерним процессом `mtevil` (`serve()`) и mock DC/ME.

## 1. Устройство стенда

- `crates/data-plane/src/media_bench.rs` (cfg(test), запускается только по `--ignored`):
  - mock DC принимает FakeTLS/obfuscated2-заголовок, читает запрос и потоково генерирует детерминированный байтовый паттерн (`pattern_byte(offset)`), разбивая его на MTProto-кадры (по умолчанию 64 КиБ), шифрует непрерывным AES-CTR и отправляет; опционально ограничивает скорость (`rate_mbps`); не хранит весь ответ в памяти;
  - клиент выполняет FakeTLS handshake, отправляет init/запрос, читает TLS-записи, декодирует кадры и проверяет каждый байт паттерна по глобальному смещению; поддерживает half-close (`shutdown` write half), паузы чтения, лимит `SO_RCVBUF`, ограничение скорости чтения, отмену после N байт, ограничение длительности soak;
  - сервер работает в отдельном дочернем процессе (`tests::bench::bench_proxy_child`), поэтому CPU/RSS/FD/Tokio tasks относятся к процессу сервера; parent-процесс содержит mock DC и клиентов;
  - метрики: байты/кадры, connect/handshake/TTFB/total, throughput, паузы (`pause_events`), время восстановления после паузы, число/длительность остановок чтения (`read_stall_count`, `read_stall_ms`), ошибки, integrity_ok, completed/cancelled/duration_reached, CPU, RSS before/peak/delta, FD before/peak/after, Tokio tasks baseline/peak/after, shutdown, allocation profile сервера.
- Локальный user-space shaper (`spawn_shaping_proxy`):
  - байтовый TCP-прокси с раздельными направлениями, ограниченной очередью (BDP = rate × RTT), задержкой RTT/2 в каждую сторону, jitter на чанк, token-bucket ограничением скорости и опциональной паузой downstream после N байт (временная недоступность upstream);
  - не является packet-level эмулятором TCP (не моделирует потери пакетов, переупорядочивание, congestion control); `unshare -n true` в окружении недоступен (`network_namespace_available=false`), настройки сети хоста не менялись.
- Наборы:
  - `quick` — 10 МиБ поток, 4 параллельных×10 МиБ, 2 быстрых + 2 медленных, пауза 0.8 с с буфером 64 КиБ, half-close FIN, отмена на 1 МиБ, остановка сервера с активным соединением;
  - `standard` — 100 МиБ, 4×100 МиБ, slow upstream 80 Мбит/с, slow downstream 32 Мбит/с, две паузы на 32 МиБ, параллельные быстрые/медленные;
  - `stress` — 1 ГиБ, 8×64 МиБ, 4 быстрых + 8 медленных, 3 паузы на 64 МиБ, отмена на 2 МиБ из 128 МиБ, остановка сервера с 4 активными клиентами;
  - `soak` — непрерывная передача 10 минут (по умолчанию `MTEVIL_MEDIA_SOAK_SECONDS=600`, скорость 80 Мбит/с); можно задать 10–30 минут;
  - `bad-network` — матрица RTT/скорости/дополнительных условий (ниже).

### Соответствие требованиям Stage 3

| № | Сценарий | Где реализован |
|---:|---|---|
| 1 | 10 МиБ | `quick: stream_10mib` |
| 2 | 100 МиБ | `standard: stream_100mib`, `parallel_4x100mib` |
| 3 | 1 ГиБ | `stress: stream_1gib` |
| 4 | непрерывно 10–30 минут | `soak: continuous_soak_*` (600 с по умолчанию) |
| 5 | параллельное скачивание | `parallel_4x10mib`, `parallel_4x100mib`, `parallel_8x64mib` |
| 6 | быстрые и медленные одновременно | `fast_and_slow_2fast_2slow`, `fast_and_slow_parallel_standard`, `parallel_4fast_8slow_2mib` |
| 7 | клиент временно не читает | `pause_resume_limited_buffer`, `multi_pause_32mib_limited_buffer`, `pause_resume_64mib_limited_buffer` (буфер 64 КиБ) |
| 8 | возобновление после паузы | те же сценарии + `recovery_after_last_pause_ms` |
| 9 | обрыв соединения во время передачи | `client_cancel_midstream`, `client_cancel_64mib` |
| 10 | FIN и half-close | `client_half_close_fin` (10 МиБ) |
| 11 | отмена передачи клиентом | `client_cancel_*` (отмена после 1/2 МиБ) |
| 12 | остановка сервера при активных соединениях | `server_stop_active_connections`, `server_stop_active_stress_4clients` |

Потоковость и целостность: ни mock DC, ни клиент не выделяют весь файл в памяти; 1 ГиБ проходит через буферы фиксированного размера (RSS delta ≈1.5 МБ), каждый кадр проверяется по паттерну; при несовпадении/ошибке тест падает.

### Запуск

```bash
MTEVIL_MEDIA_BENCH_OUT_DIR=/tmp/opencode/mtevil-media-bench scripts/run_media_bench.sh quick
MTEVIL_MEDIA_BENCH_OUT_DIR=/tmp/opencode/mtevil-media-bench scripts/run_media_bench.sh standard
MTEVIL_MEDIA_BENCH_OUT_DIR=/tmp/opencode/mtevil-media-bench scripts/run_media_bench.sh stress
MTEVIL_MEDIA_BENCH_OUT_DIR=/tmp/opencode/mtevil-media-bench MTEVIL_MEDIA_SOAK_SECONDS=600 \
  scripts/run_media_bench.sh soak
MTEVIL_MEDIA_BENCH_OUT_DIR=/tmp/opencode/mtevil-media-bench scripts/run_media_bench.sh bad-network
```

Скрипт требует ровно один выполненный тест (`1 passed`) и наличие JSON-результата; при 0 запущенных тестов завершается ошибкой. Ручной workflow: `.github/workflows/media-bench.yml` (`workflow_dispatch`, входы `suite`, `soak_seconds`, `soak_rate_mbps`, artifacts). Обычные PR тяжёлые сценарии не запускают.

## 2. Результаты media suites (интеграционная ветка)

### 2.1 Quick

| Сценарий | Результат |
|---|---|
| `stream_10mib` | 10485760 Б; integrity_ok=True; completed=True; total=16.6 мс; 602.70 МиБ/с; TTFB=3.84 мс; RSS delta=1344 КиБ; FD 10→10; tasks 2→2; alloc 148906 Б/232 op; errors=нет |
| `parallel_4x10mib` | 4 клиентов, 41943040 Б, wall 18.0 мс, integrity ok, bad=нет |
| `fast_and_slow_2fast_2slow` | 4 клиентов, 16777216 Б, wall 2066.4 мс, integrity ok, bad=нет; fast total ~5.2 мс, slow total ~2065.9–2066.0 мс |
| `pause_resume_limited_buffer` | 8388608 Б; integrity_ok=True; completed=True; recovery=0.0084 мс; total=814.8 мс; 9.82 МиБ/с; TTFB=3.23 мс; RSS delta=1476 КиБ; FD 10→10; tasks 2→2; alloc 148870 Б/233 op; errors=нет |
| `client_half_close_fin` | 10485760 Б; integrity_ok=True; completed=True; total=17.5 мс; 570.54 МиБ/с; TTFB=3.49 мс; RSS delta=1312 КиБ; FD 10→10; tasks 2→2; alloc 149416 Б/240 op; errors=нет |
| `client_cancel_midstream` | 1048576 Б; integrity_ok=True; completed=False; total=4.2 мс; 238.83 МиБ/с; TTFB=3.00 мс; RSS delta=1400 КиБ; FD 10→10; tasks 2→2; alloc 143027 Б/246 op; errors=нет |
| `server_stop_active_connections` | active=1, shutdown wall=3.32 мс, serve shutdown=0.20 мс, tasks_after=0, client 0: 2097152 Б, errors=['unexpected_eof after 2097152 bytes'] |

### 2.2 Standard

| Сценарий | Результат |
|---|---|
| `stream_100mib` | 104857600 Б; integrity_ok=True; completed=True; total=154.5 мс; 647.45 МиБ/с; TTFB=2.79 мс; RSS delta=1408 КиБ; FD 10→10; tasks 2→2; alloc 149078 Б/235 op; errors=нет |
| `parallel_4x100mib` | 4 клиентов, 419430400 Б, wall 135.7 мс, integrity ok, bad=нет |
| `upstream_rate_20mib_80mbps` | 20971520 Б; integrity_ok=True; completed=True; total=2091.6 мс; 9.56 МиБ/с; TTFB=0.22 мс; RSS delta=1348 КиБ; FD 10→10; tasks 2→2; alloc 149456 Б/240 op; errors=нет |
| `client_rate_10mib_32mbps` | 10485760 Б; integrity_ok=True; completed=True; total=2605.9 мс; 3.84 МиБ/с; TTFB=2.74 мс; RSS delta=1592 КиБ; FD 10→10; tasks 2→2; alloc 148862 Б/232 op; errors=нет |
| `multi_pause_32mib_limited_buffer` | 33554432 Б; integrity_ok=True; completed=True; recovery=0.0085 мс; total=1552.3 мс; 20.61 МиБ/с; TTFB=2.93 мс; RSS delta=1336 КиБ; FD 10→10; tasks 2→2; alloc 148962 Б/234 op; errors=нет |
| `fast_and_slow_parallel_standard` | 6 клиентов, 25165824 Б, wall 2066.4 мс, integrity ok, bad=нет; fast total ~5.5 мс, slow total ~2065.9–2066.0 мс |

### 2.3 Stress

| Сценарий | Результат |
|---|---|
| `stream_1gib` | 1073741824 Б; integrity_ok=True; completed=True; total=1180.3 мс; 867.60 МиБ/с; TTFB=3.20 мс; RSS delta=1592 КиБ; FD 10→10; tasks 2→2; alloc 149086 Б/235 op; errors=нет |
| `parallel_8x64mib` | 8 клиентов, 536870912 Б, wall 144.6 мс, integrity ok, bad=нет |
| `parallel_4fast_8slow_2mib` | 12 клиентов, 25165824 Б, wall 2032.9 мс, integrity ok, bad=нет; fast total ~5.7 мс, slow total ~2032.0–2032.3 мс |
| `pause_resume_64mib_limited_buffer` | 67108864 Б; integrity_ok=True; completed=True; recovery=0.0084 мс; total=3607.4 мс; 17.74 МиБ/с; TTFB=3.10 мс; RSS delta=1472 КиБ; FD 10→10; tasks 2→2; alloc 148978 Б/235 op; errors=нет |
| `client_cancel_64mib` | 2097152 Б; integrity_ok=True; completed=False; total=6.0 мс; 330.82 МиБ/с; TTFB=3.08 мс; RSS delta=1464 КиБ; FD 10→10; tasks 2→2; alloc 143055 Б/246 op; errors=нет |
| `server_stop_active_stress_4clients` | active=4, shutdown wall=2.19 мс, serve shutdown=0.25 мс, tasks_after=0, client 0: 4194304 Б, errors=['unexpected_eof after 4194304 bytes']; client 1: 4259840 Б, errors=['unexpected_eof after 4259840 bytes']; client 2: 4194304 Б, errors=['unexpected_eof after 4194304 bytes']; client 3: 4194304 Б, errors=['unexpected_eof after 4194304 bytes'] |

### 2.4 Soak (10 минут)

| Параметр | Значение |
|---|---|
| Сценарий | `continuous_soak_600s_80mbps` (600 с, 80.0 Мбит/с) |
| Передано клиентом | 6000017408 Б (5722.1 МиБ), кадров 91553 |
| Целостность / ошибки | integrity_ok=True, errors=[], duration_reached=True |
| Время / скорость | 600.0 с, 9.54 МиБ/с, TTFB 0.27 мс |
| CPU / RSS | CPU 11510 мс, RSS 11176→12564 КиБ (delta 1388 КиБ) |
| FD / задачи / alloc | FD 10→10 (peak 12), tasks 2→2 (peak 3), alloc 143605 Б / 254 ops |
| Shutdown | serve 0.076 мс, child exit 3.00 мс |

Примечание: в сохранённом JSON 600-с прогона поле `mock_bytes_sent` равно 0 из-за того, что счётчик mock DC снимался до завершения прогона; этот артефакт признан невалидным, заменён валидным 600-с прогоном на финальной версии (раздел 5.2) и перемещён в `docs/bench-results/invalid/media-soak-600s-mock-counter0.json`. После исправления harness контрольный 10-с validation-прогон (`media-soak-10s-validation.json`) также показал корректные счётчики (client 100 007 936 Б, mock 100 073 472 Б) и integrity_ok=true. Клиентские 6 000 017 408 Б в прежнем 600-с прогоне проверены побайтно (integrity_ok=true).

## 3. Симуляция плохого соединения (bad-network)

Матрица (репрезентативная, не полный перебор): RTT 20/80/150/300 мс при 50 Мбит/с и 4 МиБ; скорость 1/5/20/100 Мбит/с при RTT 80 мс и jitter 10 мс (размеры 1/2/5/10 МиБ); дополнительные условия — jitter 40 мс + буфер 64 КиБ + пауза 0.8 с, медленный upstream 5 Мбит/с, медленный downstream 5 Мбит/с, временная недоступность upstream 1.5 с после 512 КиБ.

| Сценарий | TTFB, мс | Handshake, мс | Total, мс | Скорость, МиБ/с | Байты | Остановки (count / ms) | Recovery, мс | Ошибки |
|---|---:|---:|---:|---:|---:|---|---:|---|
| `rtt_20ms_4mib_50mbps` | 28.95 | 22.57 | 962.66 | 4.16 | 4194304 | 0 / 0.0 | — | нет |
| `rtt_80ms_4mib_50mbps` | 87.91 | 83.37 | 1031.16 | 3.88 | 4194304 | 0 / 0.0 | — | нет |
| `rtt_150ms_4mib_50mbps` | 156.69 | 151.98 | 1098.53 | 3.64 | 4194304 | 0 / 0.0 | — | нет |
| `rtt_300ms_4mib_50mbps` | 309.32 | 302.10 | 1241.71 | 3.22 | 4194304 | 0 / 0.0 | — | нет |
| `rate_1mbps_1mib_rtt80_jitter10` | 264.32 | 73.29 | 8465.89 | 0.12 | 1048576 | 0 / 0.0 | — | нет |
| `rate_5mbps_2mib_rtt80_jitter10` | 109.90 | 73.31 | 3559.04 | 0.56 | 2097152 | 0 / 0.0 | — | нет |
| `rate_20mbps_5mib_rtt80_jitter10` | 91.29 | 73.23 | 2512.55 | 1.99 | 5242880 | 0 / 0.0 | — | нет |
| `rate_100mbps_10mib_rtt80_jitter10` | 88.15 | 74.16 | 1590.06 | 6.29 | 10485760 | 0 / 0.0 | — | нет |
| `rtt150_jitter40_rate20_limited_buffer_pause` | 162.32 | 117.57 | 2093.59 | 1.91 | 4194304 | 0 / 0.0 | 0.03 | нет |
| `slow_upstream_5mbps_2mib` | 42.86 | 0.24 | 3516.21 | 0.57 | 2097152 | 0 / 0.0 | — | нет |
| `slow_downstream_5mbps_2mib` | 71.50 | 42.87 | 3520.53 | 0.57 | 2097152 | 0 / 0.0 | — | нет |
| `temporary_upstream_outage_1500ms` | 42.40 | 0.25 | 3491.64 | 1.15 | 4194304 | 1 / 1508.8 | — | нет |

Ограничения эмуляции: задержка применяется как one-way latency в user-space байтовом shaper с BDP-очередью и token-bucket (не packet-level TCP); потери пакетов, реordering и congestion control не моделируются; network namespace недоступен (`network_namespace_available=false`), сетевые настройки хоста не изменялись.

## 4. ME queue budget matrix и видео-пауза

| Сценарий | Бюджет | Отключений | Accepted bytes p50 | ΔRSS queued p50/p95, КиБ | Resume p50, мс |
|---|---|---:|---:|---|---:|
| `memory_64k` | main_unlimited | 0/3 | 4194304 | 6484 / 6676 | 1.15 |
| `memory_64k` | 1mib | 3/3 | 1048576 | 4752 / 5136 | 0.37 |
| `memory_64k` | 2mib | 3/3 | 2097152 | 4624 / 4756 | 0.68 |
| `memory_64k` | 4mib | 0/3 | 4194304 | 6732 / 6796 | 1.16 |
| `memory_64k` | 8mib | 0/3 | 4194304 | 6544 / 6676 | 1.11 |
| `memory_256k` | main_unlimited | 0/3 | 16777216 | 25352 / 25992 | 4.70 |
| `memory_256k` | 1mib | 3/3 | 1048576 | 17680 / 18192 | 0.38 |
| `memory_256k` | 2mib | 3/3 | 2097152 | 18776 / 18956 | 0.73 |
| `memory_256k` | 4mib | 3/3 | 4194304 | 20696 / 21260 | 1.41 |
| `memory_256k` | 8mib | 3/3 | 8388608 | 25356 / 25428 | 2.67 |
| `video_pause_4mib_burst` | main_unlimited | 0/3 | 4194304 | 6604 / 6672 | 1.18 |
| `video_pause_4mib_burst` | 1mib | 3/3 | 1048576 | 4748 / 4816 | 0.37 |
| `video_pause_4mib_burst` | 2mib | 3/3 | 2097152 | 4752 / 4816 | 0.60 |
| `video_pause_4mib_burst` | 4mib | 0/3 | 4194304 | 6676 / 6800 | 1.21 |
| `video_pause_4mib_burst` | 8mib | 0/3 | 4194304 | 5320 / 6544 | 1.26 |

Вывод и обоснование 4 МиБ — в `docs/performance-review.md` и `docs/evidence-log.md`.

## 5. Финальный цикл: ME relay pause/resume/close и повторный soak (2026-12-20)

После исправления P1 lifecycle-дефектов ME-сессий (`docs/final-validation.md`) все media suites перезапущены на финальной версии; сырые результаты обновлены в `docs/bench-results/`.

### 5.1 ME relay длительная передача, пауза чтения, восстановление и закрытие

Сценарий `me::tests::me_media_relay_pause_resume_and_close` (release, локальный mock ME, 256 МиБ, 4096 кадров по 64 КиБ, `SO_RCVBUF=64 КиБ`): клиент читает начальный burst 1 МиБ, затем не читает 1000 мс, пока upstream отправляет ещё 2 МиБ в пределах 4 МиБ бюджета очереди ME; затем чтение возобновляется, проверяется побайтовая целостность всех 256 МиБ, время восстановления, ровно один `RPC_CLOSE_EXT` на `conn_id`, `active_sessions=0`, `backpressure_drops=0`, `dropped_close_ext=0`, FD/tasks/alloc. Запуск:

```bash
MTEVIL_MEDIA_BENCH_OUT_DIR=/tmp/opencode/mtevil-media-bench scripts/run_media_bench.sh me-relay
# размер по умолчанию 256 МиБ; переопределяется MTEVIL_ME_MEDIA_MIB
```

Результат:

| Параметр | Значение |
|---|---|
| Сценарий | `me_media_relay_pause_resume_and_close` (ME relay через локальный mock ME) |
| Объём | 256 МиБ, 4096 кадров × 65536 Б; получено 4096 кадров / 268,435,456 Б |
| Целостность | integrity_ok=true, relay_finished=true, relay_error=session idle timeout после FIN (ожидаемое завершение) |
| Пауза чтения / восстановление | pause_ms_requested=1000, pause_ms_actual=1000.60 мс, recovery_ms=0.0435 мс |
| Время / скорость | 13014.7 мс (включая паузу), 19.67 МиБ/с |
| RSS / FD / tasks | RSS 11128→14532 КиБ (delta 3404 КиБ); FD 17→14; tasks 9→8 |
| Alloc | 3491495009 Б / 69789 ops, peak_live 18246920 Б |
| Закрытие ME-сессии | close_ext_count=1 (ровно 1), backpressure_drops=0, dropped_close_ext=0, active_sessions_after=0 |

### 5.2 Повторный soak 600 с при 80 Мбит/с (замена невалидного JSON)

Прежний `docs/bench-results/media-soak-600s.json` содержал `mock_bytes_sent=0` (счётчик mock DC снимался до завершения прогона) и явно признан невалидным; он перемещён в `docs/bench-results/invalid/media-soak-600s-mock-counter0.json`. Новый полный 600-секундный прогон на финальной версии выполнен с `MTEVIL_MEDIA_SOAK_SECONDS=600 MTEVIL_MEDIA_SOAK_RATE_MBPS=80`; новый валидный `docs/bench-results/media-soak-600s.json` содержит ненулевой `mock_bytes_sent`:

Полный 600-с прогон (release, mock DC, 80 Мбит/с): `continuous_soak_600s_80mbps` — 600.0 с, 6,000,017,408 Б (91,553 кадров), integrity_ok=true, errors=[], `mock_bytes_sent=6000082944` (nonzero), throughput 9.54 МиБ/с, TTFB 0.29 мс, RSS 11596→13064 КиБ (delta 1468 КиБ), FD 10→12→10, tasks 2→3→2, alloc 143645 Б / 254 ops, serve shutdown 0.062 мс. Прежний невалидный JSON с `mock_bytes_sent=0` заменён и перемещён в `docs/bench-results/invalid/`.

### 5.3 Итоговые quick / standard / stress / bad-network


#### Quick (финальный прогон)

| Сценарий | Байты / integrity / completed | Throughput, МиБ/с | TTFB, мс | RSS delta, КиБ | FD / tasks after | Mock bytes | Alloc / shutdown |
|---|---|---:|---:|---:|---|---:|---|
| `stream_10mib` | 10485760 / true / true | 667.57 | 2.68 | 1280 | 10 / 2 | 10485760 | 148826 / 0.064 |
| `parallel_4x10mib` | 4 клиентов, 41943040 Б, integrity=true, errors=[] | — | — | — | — / — | — | wall 15.1 мс |
| `fast_and_slow_2fast_2slow` | 4 клиентов, 16777216 Б, integrity=true, errors=[] | — | — | — | — / — | — | wall 2066.6 мс |
| `pause_resume_limited_buffer` | 8388608 / true / true | 9.82 | 3.40 | 1220 | 10 / 2 | 8388608 | 148966 / 0.073 |
| `client_half_close_fin` | 10485760 / true / true | 610.60 | 3.27 | 1120 | 10 / 2 | 10485760 | 149428 / 0.071 |
| `client_cancel_midstream` | 1048576 / true / false | 217.88 | 3.36 | 1284 | 10 / 2 | 5242880 | 143123 / 0.091 |
| `server_stop_active_connections` | shutdown wall 3.46 мс; serve 0.254 мс; clients=1 | — | — | — | — / tasks_after=0 | — | — |

#### Standard (финальный прогон)

| Сценарий | Байты / integrity / completed | Throughput, МиБ/с | TTFB, мс | RSS delta, КиБ | FD / tasks after | Mock bytes | Alloc / shutdown |
|---|---|---:|---:|---:|---|---:|---|
| `stream_100mib` | 104857600 / true / true | 600.15 | 3.02 | 1340 | 10 / 2 | 104857600 | 148950 / 0.066 |
| `parallel_4x100mib` | 4 клиентов, 419430400 Б, integrity=true, errors=[] | — | — | — | — / — | — | wall 167.2 мс |
| `upstream_rate_20mib_80mbps` | 20971520 / true / true | 9.56 | 0.19 | 1284 | 10 / 2 | 20971520 | 149416 / 0.060 |
| `client_rate_10mib_32mbps` | 10485760 / true / true | 3.84 | 2.98 | 1472 | 10 / 2 | 10485760 | 148938 / 0.069 |
| `multi_pause_32mib_limited_buffer` | 33554432 / true / true | 20.57 | 2.99 | 1464 | 10 / 2 | 33554432 | 148854 / 0.062 |
| `fast_and_slow_parallel_standard` | 6 клиентов, 25165824 Б, integrity=true, errors=[] | — | — | — | — / — | — | wall 2066.9 мс |

#### Stress (финальный прогон)

| Сценарий | Байты / integrity / completed | Throughput, МиБ/с | TTFB, мс | RSS delta, КиБ | FD / tasks after | Mock bytes | Alloc / shutdown |
|---|---|---:|---:|---:|---|---:|---|
| `stream_1gib` | 1073741824 / true / true | 1076.96 | 2.97 | 1400 | 10 / 2 | 1073741824 | 148978 / 0.055 |
| `parallel_8x64mib` | 8 клиентов, 536870912 Б, integrity=true, errors=[] | — | — | — | — / — | — | wall 142.4 мс |
| `parallel_4fast_8slow_2mib` | 12 клиентов, 25165824 Б, integrity=true, errors=[] | — | — | — | — / — | — | wall 2033.4 мс |
| `pause_resume_64mib_limited_buffer` | 67108864 / true / true | 17.73 | 3.19 | 1280 | 10 / 2 | 67108864 | 148998 / 0.060 |
| `client_cancel_64mib` | 2097152 / true / false | 332.16 | 3.00 | 1492 | 10 / 2 | 6750208 | 143003 / 0.093 |
| `server_stop_active_stress_4clients` | shutdown wall 2.23 мс; serve 0.235 мс; clients=4 | — | — | — | — / tasks_after=0 | — | — |

#### Bad-network (финальный прогон)

| Сценарий | Байты / integrity | Total, мс | Throughput, МиБ/с | TTFB, мс | Handshake, мс | Stalls (count / мс) | Recovery, мс | Errors |
|---|---|---:|---:|---:|---:|---|---:|---|
| `rtt_20ms_4mib_50mbps` | 4194304 / true | 965.3 | 4.14 | 29.01 | 22.56 | 0 / 0.0 | — | [] |
| `rtt_80ms_4mib_50mbps` | 4194304 / true | 1023.9 | 3.91 | 87.73 | 82.18 | 0 / 0.0 | — | [] |
| `rtt_150ms_4mib_50mbps` | 4194304 / true | 1096.5 | 3.65 | 159.06 | 152.10 | 0 / 0.0 | — | [] |
| `rtt_300ms_4mib_50mbps` | 4194304 / true | 1244.2 | 3.21 | 309.38 | 302.51 | 0 / 0.0 | — | [] |
| `rate_1mbps_1mib_rtt80_jitter10` | 1048576 / true | 8465.0 | 0.12 | 264.40 | 74.11 | 0 / 0.0 | — | [] |
| `rate_5mbps_2mib_rtt80_jitter10` | 2097152 / true | 3563.7 | 0.56 | 111.33 | 73.18 | 0 / 0.0 | — | [] |
| `rate_20mbps_5mib_rtt80_jitter10` | 5242880 / true | 2511.4 | 1.99 | 94.35 | 74.10 | 0 / 0.0 | — | [] |
| `rate_100mbps_10mib_rtt80_jitter10` | 10485760 / true | 1586.3 | 6.30 | 87.08 | 74.22 | 0 / 0.0 | — | [] |
| `rtt150_jitter40_rate20_limited_buffer_pause` | 4194304 / true | 2107.6 | 1.90 | 164.80 | 116.58 | 0 / 0.0 | 0.04 | [] |
| `slow_upstream_5mbps_2mib` | 2097152 / true | 3515.6 | 0.57 | 43.94 | 0.27 | 0 / 0.0 | — | [] |
| `slow_downstream_5mbps_2mib` | 2097152 / true | 3517.4 | 0.57 | 71.41 | 41.81 | 0 / 0.0 | — | [] |
| `temporary_upstream_outage_1500ms` | 4194304 / true | 3498.9 | 1.14 | 42.30 | 0.24 | 1 / 1508.9 | — | [] |
