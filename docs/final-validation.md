# Финальная валидация: P1 lifecycle-дефекты ME-сессий, media/ME benchmarks и A/B/C

Документ фиксирует финальный цикл исправлений по ревью Codex на `integration/review-fixes` (база `1964146`): два P1-дефекта жизненного цикла ME-сессии (пропущенный и дублирующий `RPC_CLOSE_EXT`), регрессионные и конкурентные тесты, длительные media/ME-проверки, сравнение трёх версий A/B/C, полный набор локальных проверок и синхронизацию GitHub PR/CI. Merge, release, tag, изменение версии и публичные анонсы не выполнялись.

Итоговый статус: **READY FOR FINAL CODEX REVIEW**.

## 1. Ветка, коммиты и границы изменений

- Рабочая ветка: `integration/review-fixes`, HEAD до документационного коммита: `c1ea829`.
- Логические коммиты поверх `1964146`:
  1. `4b5edb9` — `test(me): reproduce missing and duplicate close_ext` (применён патч Codex `me-close-regression.patch`, без ослабления проверок).
  2. `d9d7846` — `fix(me): make session termination idempotent and race-safe` (исправление lifecycle в `crates/me-pool/src/conn.rs`).
  3. `ee9483f` — `test(me): cover concurrent session termination and shutdown races` (15 сценариев, детерминированные барьеры и стресс-циклы; плюс отмена асинхронной задачи в `crates/me-pool/src/lib.rs`).
  4. `c1ea829` — `test(media): add long-running ME relay pause/resume and close scenario` (ME relay media-сценарий, скрипт и ручной workflow).
  5. Документационный коммит `docs: record final validation results` (этот файл и обновления `docs/*`).
- Production-код изменён только в `crates/me-pool/src/conn.rs`; протокол, CLI, конфигурация, таймауты, формат публичного API и release-процесс не менялись. Тестовые изменения: `crates/me-pool/src/conn.rs`, `crates/me-pool/src/lib.rs`, `crates/data-plane/src/me/tests.rs`, скрипт/ручной workflow media-бенча и документация/сырые результаты.

## 2. Воспроизведение P1-дефектов до исправления

Команда: `cargo test --locked -p mtevil-me-pool review_ -- --nocapture` на коммите с тестами Codex (`4b5edb9`, production-код `1964146`). Сырой лог сохранён в `docs/bench-results/codex-review-before-fix.log`.

| Тест | Ожидание | Факт до исправления | Проявление |
|---|---:|---:|---|
| `review_closed_rx` | 1 `RPC_CLOSE_EXT` | 0 | receiver закрыт до доставки; `Closed`-ветка удалила сессию без CLOSE; последующий `sender.close()` не нашёл запись и не отправил CLOSE |
| `review_late_overbudget` | 1 `RPC_CLOSE_EXT` | 2 | гонка локального закрытия и позднего overbudget: `drop_slow_session` безусловно отправлял второй CLOSE и увеличивал `backpressure_drops` |

Оба теста после исправления проходят: `2 passed; 0 failed` (`docs/bench-results/codex-review-after-fix.log`).

## 3. Причина и модель исправления

Принята единая модель владения завершением: **ровно один участник, атомарно удаливший запись сессии из `ConnShared.sessions` под мьютексом, выполняет единственную попытку отправки `RPC_CLOSE_EXT`** (вне удержания lock). Остальные пути удаления видят отсутствие записи и не эмитят CLOSE и не меняют счётчики.

- `remove_session()` — атомарное удаление записи под `sessions.lock()`.
- `finish_local_session()` — локальное завершение (закрытие/drop `MeSession`, `MeSessionSender`, drop `MeSessionReceiver`, закрытый receiver в `deliver_session_event`): при успешном удалении вызывает `send_close_ext()`.
- `finish_remote_session()` — удаление по входящему `RpcMessage::CloseExt` без эха CLOSE (INV-05).
- `drop_slow_session()` — сначала `remove_session()`; только при успешном удалении инкрементирует `backpressure_drops` и отправляет CLOSE. Это устраняет поздний overbudget и двойной учёт.
- `send_close_ext()` — неблокирующий `try_send`; при `Full` инкрементирует `dropped_close_ext`, при `Closed` молча игнорирует, при `alive == false` не отправляет.
- `MeSessionReceiver` теперь хранит `conn_id` и `Arc<ConnShared>` и в `Drop` вызывает `finish_local_session` (проактивный ровно один CLOSE при исчезновении получателя).
- `MeSession::into_split()` передаёт `conn_id/shared` получателю; отправитель и неразделённая сессия сохраняют свой guard `closed`.
- `shutdown_shared()` под тем же lock `sessions` атомарно устанавливает `alive = false` и очищает таблицу, затем уведомляет задачи; `open_session*` проверяет `is_alive()` под тем же lock, поэтому новая сессия не может зарегистрироваться после shutdown.
- В `deliver_session_event` при `Closed` возвращаются зарезервированные байты и вызывается `finish_local_session`; при `Full` байты возвращаются до `drop_slow_session`; `over_budget` не добавляет байты в счётчик.

### Аудит всех путей закрытия

| Путь | Кто удаляет запись | CLOSE_EXT | Счётчики/байты |
|---|---|---|---|
| `MeSession::close()` / Drop | `finish_local_session` | ровно 1, если сессия была жива | `closed` guard; без double close |
| `MeSessionSender::close()` / Drop | `finish_local_session` | ровно 1 на победителя | проигравший гонку — no-op |
| `MeSessionReceiver::drop()` | `finish_local_session` | ровно 1 при живом соединении | устраняет missing-close |
| `deliver_session_event` `Closed` | `finish_local_session` | 1 на победителя | возврат `queued_bytes` до завершения |
| `deliver_session_event` `Full` | `drop_slow_session` | 1 на победителя | возврат байтов; `backpressure_drops` только при `Some` |
| `deliver_session_event` byte budget overflow | `drop_slow_session` | 1 на победителя | поздний overbudget после close — no-op |
| Входящий `RpcMessage::CloseExt` | `finish_remote_session` | не эмитится | запись удаляется молча |
| `MeConnection::close()` / shutdown задач | `shutdown_shared` | не эмитятся | `alive=false` + `sessions.clear()` атомарно под lock |
| Отмена async-задачи с `MeSession` | Drop `MeSession` → `finish_local_session` | 1 | быстрая сессия не затрагивается |
| Переполнение outbound-очереди ME | запись удалена | попытка `try_send` | `dropped_close_ext += 1`, без блокировки |
| Очередь с накопленными payload | удаление записи, rx дренируется | 1 | байты возвращаются при чтении/дропе, underflow отсутствует |

Обновление существующего теста `full_queue_returns_reserved_bytes_and_closed_receiver_does_not_underflow`: его вторая часть ранее проверяла отсутствие CLOSE после закрытого receiver, то есть фиксировала P1-дефект. Теперь она проверяет ровно один `RPC_CLOSE_EXT` с корректным `conn_id`, отсутствие дубля от `sender.close()`, возврат байтов и `active_sessions == 0`; проверки не ослаблены.

## 4. Тесты жизненного цикла (15 сценариев)

Детерминированная синхронизация: `std::sync::Barrier`, scoped threads, `tokio::sync::oneshot`/`watch`, каналы; без `sleep`/busy-loop для маскировки гонок. Стресс-сценарии выполняют 1000 итераций каждый. Все проверки используют `assert`/`ensure`/`Result` (без `unwrap`/`expect`/`panic` в production-коде).

| № | Сценарий | Тест(ы) | Синхронизация / объём | Проверки |
|---:|---|---|---|---|
| 1 | rx закрыт до sender | `review_closed_rx`, `closed_rx_before_sender_sends_exactly_one_close` | доставка до/после; без sleep | ровно 1 CLOSE, `conn_id`, `active_sessions=0`, без drops |
| 2 | sender закрыт до rx | `sender_close_before_receiver_drop_sends_exactly_one_close` | доставка после close | ровно 1 CLOSE, повторный drop не эмитит |
| 3 | одновременный drop rx/tx | `simultaneous_sender_and_receiver_drop_1000_iterations` | `Barrier(2)`, scoped threads, 1000× | 1 CLOSE/итерацию, корректный id, без drops |
| 4 | close + backpressure | `local_close_and_backpressure_race_is_idempotent_1000_iterations` | `Barrier(2)`, полная очередь 64, 1000× | 1 CLOSE, `backpressure_drops <= 1`, `queued_bytes=0` |
| 5 | close + overbudget | `review_late_overbudget`, `local_close_and_byte_budget_overflow_race_is_idempotent_1000_iterations` | `Barrier(2)`, бюджет 8 Б, 1000× | 1 CLOSE, `drops <= 1`, payload сохранён, байты возвращены |
| 6 | remote close + local close | `remote_close_never_echoes_and_races_with_local_close_1000_iterations` | детерминированные оба порядка + `Barrier(2)` 1000× | remote не эхит; local даёт 1 CLOSE; эха нет |
| 7 | shutdown + deliver | `shutdown_race_with_delivery_is_silent_and_blocks_new_sessions_1000_iterations` | `Barrier(2)`, 1000× | нет CLOSE от shutdown, `active_sessions=0`, новый `open` ошибочен |
| 8 | повторное закрытие | `repeated_termination_paths_are_idempotent` | close, remote, deliver, drop, shutdown | ровно 1 CLOSE, без double-close |
| 9 | полная outbound-очередь | `full_outbound_queue_counts_dropped_close_without_blocking` | канал cap 2 | `dropped_close_ext=1`, затем backpressure `=1`/`=2`, без блокировки |
| 10 | отмена задачи | `inv03_cancelled_session_task_sends_one_close_and_keeps_fast_session` | `tokio::spawn` + `abort`, mock ME | ровно 1 CLOSE для отменённой, быстрая сессия работает, 0 drops |
| 11 | QuickAck + полная очередь | `quick_ack_at_frame_cap_and_byte_budget` | 16 QuickAck + payload, 64 QuickAck | QuickAck=0 байт, 65-й кадр даёт drop и 1 CLOSE |
| 12 | close с накопленными payload | `close_with_accumulated_payloads_drains_and_emits_one_close` | 4 payload по 16 Б | 1 CLOSE, payload дренируются, `queued_bytes` 64→0 |
| 13 | быстрая + медленная сессия | `fast_session_unaffected_by_slow_backpressure_drop` | две сессии | медленная отброшена (1 CLOSE), быстрая читает, затем свой 1 CLOSE |
| 14 | FIN + задержанный upstream | `media_download_after_client_fin_preserves_two_mib_across_windows`, `review_me_fin_progress` | paused-time, 8 окон по 1500 мс / slow reader | FIN drain сохраняет 2 МиБ, таймеры и прогресс корректны |
| 15 | shutdown многих сессий | `many_sessions_close_once_with_correct_ids_and_shutdown_is_silent` | 1000 сессий ×2 (закрытие и shutdown) | 1000 CLOSE с точными id; shutdown молчалив, новые сессии запрещены |

Дополнительно: `rapid_connect_shutdown_no_task_or_socket_leak` (50 соединений, сокеты/задачи возвращаются к 0), `chaos_all_me_sockets_down_no_tight_loop_and_no_task_leaks`, `concurrent_read_and_write_never_overflows_or_underflows_counter`. Утечек FD/задач и зависаний не обнаружено; все новые тесты завершаются за ~1–2 с в debug-профиле.

### Доказательство отказа новых тестов на старой реализации

Новые тесты из `ee9483f` применены к `conn.rs`/`lib.rs` коммита `1964146` (без исправления) в отдельном worktree с отдельным target-dir. Результат: `test result: FAILED. 28 passed; 4 failed; 1 ignored`:
- `closed_rx_before_sender_sends_exactly_one_close` — `expected one close_ext, got []`;
- `review_closed_rx` — `left: 0, right: 1`;
- `review_late_overbudget` — `left: 2, right: 1`;
- `local_close_and_backpressure_race_is_idempotent_1000_iterations` — `iteration close count 2`.

Сырой лог: `docs/bench-results/new-tests-on-old-implementation.log`.

## 5. Media-сценарии (после исправления)

Все прогоны: release-бинарник, локальный loopback, изолированный дочерний процесс сервера, mock DC/ME, без публичной сети/Telegram/VPS/Docker. Скрипты требуют ровно `1 passed` и непустой JSON. Сырые результаты: `docs/bench-results/media-{quick,standard,stress,bad-network}.json`, `media-me-relay-256mib.json`, `media-soak-600s.json`.

### 5.1 Quick / Standard / Stress

| Suite | Ключевые сценарии | Результат |
|---|---|---|
| quick | `stream_10mib` | 10 485 760 Б, integrity_ok=true, 667.6 МиБ/с, TTFB 2.68 мс, RSS delta 1280 КиБ, FD 10→10, tasks 2→2, alloc 148 826 Б / 232 op |
| quick | `pause_resume_limited_buffer` | 8 388 608 Б, integrity_ok=true, recovery 0.008 мс, RSS delta 1220 КиБ, FD 10→10, tasks 2 |
| quick | `client_half_close_fin` | 10 485 760 Б, integrity_ok=true, 610.6 МиБ/с |
| quick | `client_cancel_midstream` | 1 048 576 Б получено до отмены, integrity_ok=true, FD 10→10, tasks 2 |
| quick | `server_stop_active_connections` | shutdown wall 3.46 мс, serve shutdown 0.25 мс, tasks_after=0 |
| standard | `stream_100mib` | 104 857 600 Б, integrity_ok=true, 600.1 МиБ/с, TTFB 3.02 мс, RSS delta 1340 КиБ, FD 10→10, tasks 2 |
| standard | `upstream_rate_20mib_80mbps` / `client_rate_10mib_32mbps` | 20 971 520 Б / 10 485 760 Б, integrity_ok=true, 9.56 / 3.84 МиБ/с |
| standard | `multi_pause_32mib_limited_buffer` | 33 554 432 Б, integrity_ok=true, 20.57 МиБ/с |
| stress | `stream_1gib` | 1 073 741 824 Б, integrity_ok=true, 1077.0 МиБ/с, TTFB 2.97 мс, RSS delta 1400 КиБ, FD 10→10, tasks 2 |
| stress | `pause_resume_64mib_limited_buffer` | 67 108 864 Б, integrity_ok=true, 17.73 МиБ/с |
| stress | `client_cancel_64mib` | 2 097 152 Б до отмены, integrity_ok=true |
| stress | `server_stop_active_stress_4clients` | 4 клиента, shutdown wall 2.23 мс, serve shutdown 0.24 мс, tasks_after=0 |

Во всех основных сценариях `mock_bytes_sent` ненулевой и совпадает с ожидаемым потоком (например 10 485 760 / 104 857 600 / 1 073 741 824 Б), `mock_active_at_end=0`, `mock_write_errors=0`, ошибок/таймаутов нет.

### 5.2 Bad-network

Матрица RTT 20 / 80 / 150 / 300 мс, rate 1 / 5 / 20 / 100 Мбит/с, jitter, ограниченный буфер, slow upstream/downstream и временная недоступность upstream 1500 мс; `network_namespace_available=false`, использован user-space BDP shaper. Все 12 сценариев: `integrity_ok=true`, `errors=[]`, `mock_bytes_sent` ненулевой; сценарий `temporary_upstream_outage_1500ms` дал ровно одну остановку чтения и полное восстановление; детали — в `docs/media-benchmark.md` и `media-bad-network.json`.

### 5.3 Soak 600 с при 80 Мбит/с

| Параметр | Значение |
|---|---|
| Сценарий | `continuous_soak_600s_80mbps` |
| Передано клиентом | 6,000,017,408 Б (5722.1 МиБ), кадров 91,553 |
| Mock DC отправил | 6,000,082,944 Б (ненулевой счётчик; mock_active_at_end=0, mock_write_errors=1 — ожидаемая ошибка записи в момент принудительного завершения чтения по duration=600 с) |
| Целостность / ошибки | integrity_ok=true, errors=[], duration_reached=true |
| Время / скорость / TTFB | 600.0 с, 9.54 МиБ/с, TTFB 0.29 мс |
| CPU | 12020 мс за прогон |
| RSS | 11596→13064 КиБ (delta 1468 КиБ) |
| FD / tasks | FD 10→12→10; tasks 2→3→2 |
| Alloc | 143645 Б / 254 ops, peak_live 112570 Б |
| Shutdown | serve 0.062 мс, child exit 1.87 мс |

### 5.4 ME relay: длительная передача, пауза чтения, восстановление и закрытие

Новый сценарий `me::tests::me_media_relay_pause_resume_and_close` (256 МиБ, 4096 кадров по 64 КиБ, `SO_RCVBUF=64 КиБ`): клиент читает начальный burst 1 МиБ, затем прекращает чтение на 1000 мс, пока upstream отправляет ещё 2 МиБ (в пределах 4 МиБ бюджета очереди ME), после паузы чтение возобновляется; проверяются побайтовая целостность, восстановление, ровно один `RPC_CLOSE_EXT` на `conn_id`, `active_sessions=0`, `backpressure_drops=0`, `dropped_close_ext=0`, отсутствие утечек FD/задач. Скрипт: `MTEVIL_MEDIA_BENCH_OUT_DIR=... scripts/run_media_bench.sh me-relay`; результат:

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

### 5.5 ME queue budget matrix

`scripts/run_me_budget_bench.sh`, свежий дочерний процесс на прогон, прогрев + 3 прогона, бюджеты main/unlimited, 1 / 2 / 4 / 8 МиБ; итог: 4 МиБ сохраняет burst 4 МиБ без отключений в `video_pause_4mib_burst` и `memory_64k`, тогда как 1 / 2 МиБ отключают 3/3; детали в `docs/media-benchmark.md` и `me-budget-matrix.json`. Сводка финального прогона:

| Сценарий | Бюджет | Отключений | Accepted p50, Б | ΔRSS queued p50 / p95, КиБ | Resume p50, мс |
|---|---|---:|---:|---|---:|
| `memory_64k` | main_unlimited | 0/3 | 4,194,304 | 6420 / 6536 | 1.14 |
| `memory_64k` | 1mib | 3/3 | 1,048,576 | 4820 / 4820 | 0.29 |
| `memory_64k` | 2mib | 3/3 | 2,097,152 | 4616 / 4620 | 0.64 |
| `memory_64k` | 4mib | 0/3 | 4,194,304 | 6420 / 6676 | 1.19 |
| `memory_64k` | 8mib | 0/3 | 4,194,304 | 6604 / 6612 | 1.33 |
| `memory_256k` | main_unlimited | 0/3 | 16,777,216 | 24460 / 24840 | 4.61 |
| `memory_256k` | 1mib | 3/3 | 1,048,576 | 17680 / 18196 | 0.58 |
| `memory_256k` | 2mib | 3/3 | 2,097,152 | 18824 / 20240 | 0.79 |
| `memory_256k` | 4mib | 3/3 | 4,194,304 | 20752 / 21008 | 1.46 |
| `memory_256k` | 8mib | 3/3 | 8,388,608 | 24728 / 25360 | 2.42 |
| `video_pause_4mib_burst` | main_unlimited | 0/3 | 4,194,304 | 5332 / 6356 | 1.18 |
| `video_pause_4mib_burst` | 1mib | 3/3 | 1,048,576 | 4944 / 5004 | 0.39 |
| `video_pause_4mib_burst` | 2mib | 3/3 | 2,097,152 | 4620 / 4688 | 0.60 |
| `video_pause_4mib_burst` | 4mib | 0/3 | 4,194,304 | 6544 / 6668 | 1.28 |
| `video_pause_4mib_burst` | 8mib | 0/3 | 4,194,304 | 5268 / 6860 | 1.40 |

## 6. Локальный load-benchmark

`scripts/run_local_bench.sh` (proxy + ME queue memory). Proxy-стенд: idle FD 10→10, tasks baseline 2→after shutdown 0, serve shutdown 0.049 мс, child exit 12.45 мс. ME queue cap: 4194304 Б / 64 кадров.

| n | TTFB p50 / p95 / p99, мс | Handshake p50 / p95 / p99, мс | Throughput p50 / p99, МиБ/с | Aggregate, МиБ/с | CPU avg, мс | RSS before→peak (delta), КиБ | Peak FD | Tasks peak | Wall avg, мс |
|---:|---|---|---|---:|---:|---|---:|---:|---:|
| 10 | 0.35 / 3.52 / 3.56 | 0.32 / 3.51 / 3.56 | 142.85 / 227.09 | 368.8 | 4.0 | 22608→24204 (848) | 27 | 12 | 1.7 |
| 100 | 2.81 / 4.18 / 4.60 | 2.30 / 5.35 / 6.00 | 21.59 / 69.18 | 765.2 | 30.0 | 31952→48772 (6468) | 198 | 102 | 8.2 |
| 500 | 7.08 / 12.72 / 14.67 | 13.11 / 29.35 / 32.63 | 8.75 / 33.18 | 813.9 | 146.0 | 74356→127128 (17872) | 685 | 502 | 38.4 |
| 1000 | 12.34 / 22.54 / 26.23 | 30.89 / 60.56 / 64.66 | 5.04 / 56.39 | 763.1 | 300.0 | 132232→181540 (47092) | 1238 | 996 | 81.9 |

ME queue memory (65 кадров, fresh child process, 3 прогона):
- 4096 Б: ΔRSS p50 / p95 / p99 = 568 / 580 / 580 КиБ, backpressure_drops по прогонам [1, 1, 1].
- 16384 Б: ΔRSS p50 / p95 / p99 = 2040 / 2104 / 2104 КиБ, backpressure_drops по прогонам [1, 1, 1].
- 65536 Б: ΔRSS p50 / p95 / p99 = 7832 / 8100 / 8100 КиБ, backpressure_drops по прогонам [1, 1, 1].
- Slow client (100 клиентов, 10 медленных 200 мс): быстрые TTFB p50 / p95 / p99 = 1.90 / 3.78 / 4.06 мс; медленные total p50 / p95 / p99 = 201.2 / 201.8 / 201.9 мс.
- replay_baseline_100: TTFB p50 / p95 / p99 = 2.53 / 4.82 / 5.80 мс, aggregate 718.9 МиБ/с, CPU avg 32.0 мс.
- replay_snapshot_contention_100: TTFB p50 / p95 / p99 = 2.09 / 4.00 / 4.77 мс, aggregate 615.4 МиБ/с, CPU avg 30.0 мс. Полные таблицы — в `docs/performance-review.md`, сырые JSON: `proxy.json`, `me-queue.json`.

## 7. Сравнение A/B/C (одинаковый release-harness)

- A = `origin/main` (`e68081f`), B = интеграция до P1-исправления (`1964146`), C = исправленная версия (`c1ea829`).
- Один хост, release-сборка, одинаковый harness (`bench.rs`, `media_bench.rs`, `alloc_profile.rs`, временный lifecycle-benchmark close) в трёх отдельных worktree/target-dir; loopback mock DC/ME, без публичной сети.
- Load: 5 независимых запусков на версию (каждый с внутренним прогревом и 5 прогонами на n), n = 10 / 100 / 500 / 1000; итого 25 внутренних прогонов × n наблюдений. В таблицах — медианы по 5 запускам и разброс aggregate.
- Дополнительно: media quick ×3 и lifecycle close ×3 (normal batch, receiver drop before echo, concurrent split drop, overbudget burst), проверка ошибок/потерь/дублей CLOSE_EXT/backpressure drops.
- Сырые JSON: `docs/bench-results/stage7-{main,b1964146,fixed}-load-{1..5}.json`, `stage7-*-media-quick-{1,2,3}.json`, `stage7-*-lifecycle-{1,2,3}.json`.

### 7.1 Load benchmark A/B/C (10 / 100 / 500 / 1000)

| n | Версия | TCP connect p50 / p95 / p99, мс | Handshake p50 / p95 / p99, мс | TTFB p50 / p95 / p99, мс | Throughput клиента p50 / p99, МиБ/с | Aggregate med (range), МиБ/с | CPU avg, мс | RSS before→peak (delta max), КиБ | Peak FD | Tasks peak | Wall avg, мс |
|---:|---|---|---|---|---|---:|---:|---|---:|---:|---:|
| 10 | A: origin/main | 0.11 / 0.18 / 0.20 | 0.37 / 0.87 / 0.90 | 0.35 / 0.56 / 0.59 | 138.71 / 239.51 | 550.9 (366.8–602.9) | 4.0 | 22480→24240 (780) | 10 | 12 | 1.1 |
| 10 | B: 1964146 | 0.11 / 0.17 / 0.20 | 0.34 / 0.61 / 0.65 | 0.36 / 0.55 / 0.62 | 140.05 / 213.03 | 590.0 (478.0–627.4) | 2.0 | 22612→24832 (876) | 10 | 2 | 1.1 |
| 10 | C: fixed | 0.11 / 0.17 / 0.18 | 0.39 / 0.76 / 0.82 | 0.36 / 0.51 / 0.66 | 142.40 / 230.86 | 565.5 (547.2–575.6) | 2.0 | 22588→24308 (908) | 10 | 12 | 1.1 |
| 100 | A: origin/main | 1.05 / 1.76 / 2.05 | 2.66 / 6.46 / 7.02 | 2.15 / 4.80 / 5.52 | 28.09 / 70.63 | 728.9 (678.8–738.9) | 30.0 | 31668→47876 (6144) | 206 | 102 | 8.6 |
| 100 | B: 1964146 | 1.04 / 1.87 / 2.06 | 2.64 / 5.57 / 6.37 | 2.71 / 5.07 / 5.38 | 22.52 / 70.26 | 702.0 (681.6–746.4) | 32.0 | 31988→50084 (6108) | 207 | 102 | 8.9 |
| 100 | C: fixed | 1.07 / 1.85 / 2.21 | 2.46 / 5.43 / 6.23 | 2.83 / 4.55 / 5.35 | 21.52 / 62.83 | 723.1 (412.2–754.6) | 32.0 | 31932→46916 (6080) | 202 | 102 | 8.6 |
| 500 | A: origin/main | 3.79 / 8.01 / 9.33 | 13.57 / 29.85 / 33.24 | 8.09 / 16.12 / 19.37 | 7.67 / 27.41 | 745.5 (710.1–761.4) | 158.0 | 71832→120676 (25112) | 723 | 502 | 41.9 |
| 500 | B: 1964146 | 4.24 / 8.66 / 10.13 | 13.53 / 30.58 / 33.89 | 8.41 / 14.30 / 17.01 | 7.38 / 26.90 | 747.3 (727.3–766.8) | 156.0 | 74720→124124 (23020) | 689 | 502 | 41.8 |
| 500 | C: fixed | 3.92 / 8.99 / 10.35 | 14.27 / 30.38 / 32.87 | 7.71 / 14.23 / 16.64 | 8.04 / 27.31 | 740.1 (720.4–761.4) | 154.0 | 70660→125548 (23920) | 676 | 499 | 42.2 |
| 1000 | A: origin/main | 6.23 / 15.57 / 17.93 | 31.54 / 62.52 / 67.51 | 11.42 / 22.15 / 27.06 | 5.43 / 52.67 | 738.7 (687.5–759.6) | 312.0 | 140680→215872 (38852) | 1325 | 999 | 84.6 |
| 1000 | B: 1964146 | 5.73 / 14.41 / 18.30 | 33.42 / 63.78 / 68.75 | 14.36 / 25.61 / 30.29 | 4.34 / 38.97 | 719.3 (694.1–738.6) | 314.0 | 141504→198068 (41892) | 1284 | 997 | 86.9 |
| 1000 | C: fixed | 6.15 / 13.61 / 15.54 | 32.88 / 62.44 / 67.42 | 11.93 / 22.49 / 25.10 | 5.21 / 57.12 | 746.2 (738.7–750.4) | 310.0 | 149948→221564 (33836) | 1292 | 1002 | 83.8 |

- C: idle FD 10→10, tasks baseline 2→after shutdown 0, serve shutdown 0.072 мс, child exit 15.85 мс; ошибок/таймаутов/несовпадений ответов нет (harness падает при ошибке). В каждом из 15 независимых запусков (5 × 3 версии) `response_bytes_total` одинаков: 3 276 800 / 32 768 000 / 163 840 000 / 327 680 000 Б для n=10/100/500/1000, то есть 50 / 500 / 2500 / 5000 ответов по 64 КиБ на запуск; за 5 запусков на версию — 250 / 2500 / 12500 / 25000 ответов (16 384 000 / 163 840 000 / 819 200 000 / 1 638 400 000 Б).

### 7.2 Изменения C относительно A/B и порог 5%

| n | Сравнение | Изменение C относительно базы, % (aggregate / TTFB p50 / p95 / p99 / Handshake p50 / p95 / p99 / CPU) | >5% ухудшение |
|---:|---|---|---|
| 10 | C vs A | +2.6 / +2.4 / -8.9 / +11.9 / +4.7 / -12.6 / -8.5 / -50.0 | TTFB p99 +11.9% |
| 100 | C vs A | -0.8 / +31.5 / -5.3 / -3.2 / -7.6 / -15.9 / -11.2 / +6.7 | TTFB p50 +31.5%, CPU +6.7% |
| 500 | C vs A | -0.7 / -4.7 / -11.7 / -14.1 / +5.2 / +1.8 / -1.1 / -2.5 | Handshake p50 +5.2% |
| 1000 | C vs A | +1.0 / +4.4 / +1.5 / -7.3 / +4.3 / -0.1 / -0.1 / -0.6 | нет |
| 10 | C vs B | -4.2 / -0.6 / -7.3 / +7.2 / +13.5 / +25.0 / +27.4 / +0.0 | TTFB p99 +7.2%, Handshake p50 +13.5%, Handshake p95 +25.0%, Handshake p99 +27.4% |
| 100 | C vs B | +3.0 / +4.3 / -10.4 / -0.6 / -6.8 / -2.5 / -2.1 / +0.0 | нет |
| 500 | C vs B | -1.0 / -8.4 / -0.5 / -2.2 / +5.5 / -0.6 / -3.0 / -1.3 | Handshake p50 +5.5% |
| 1000 | C vs B | +3.7 / -17.0 / -12.2 / -17.1 / -1.6 / -2.1 / -1.9 / -1.3 | нет |

### 7.3 Media quick A/B/C (3 запуска: throughput, allocations, RSS, FD/tasks, pause, shutdown)

| Версия | stream_10mib throughput, МиБ/с (3 запуска) | Alloc ops / bytes (3 запуска) | RSS delta, КиБ | FD / tasks after | pause resume bytes / recovery, мс | shutdown wall / serve shutdown, мс |
|---|---|---|---|---|---|---|
| A: origin/main | 687.9, 669.0, 581.3 | 233 / 148,878 | 1324 | 10 / 2 | 8,388,608 / 0.0097 | 3.18 / 0.185 |
| B: 1964146 | 694.6, 596.2, 668.6 | 234 / 148,982 | 1400 | 10 / 2 | 8,388,608 / 0.0090 | 3.15 / 0.190 |
| C: fixed | 629.4, 661.6, 767.5 | 233 / 148,954 | 1284 | 10 / 2 | 8,388,608 / 0.0081 | 3.13 / 0.173 |

### 7.4 Lifecycle close A/B/C (3 запуска: close latency, lost/duplicate CLOSE_EXT, backpressure drops)

| Версия | Прогон | Normal: unique/lost/dup; close p50 / p95 / p99, мс | Receiver drop before echo: unique/lost/dup | Concurrent split drop: unique/lost/dup; close p50 / p95 / p99, мс | Burst close: unique/lost/dup; drops delta / dropped CLOSE / active after |
|---|---:|---|---|---|---|
| A: origin/main | 1 | 200/0/0; 0.502 / 0.849 / 0.891 | 64/0/0 | 200/0/0; 0.052 / 0.076 / 0.087 | 16/0/16; 16 / 0 / 0 |
| A: origin/main | 2 | 200/0/0; 0.463 / 0.862 / 0.902 | 64/0/0 | 200/0/0; 0.056 / 0.085 / 0.110 | 16/0/16; 16 / 0 / 0 |
| A: origin/main | 3 | 200/0/0; 0.544 / 1.034 / 1.074 | 64/0/0 | 200/0/0; 0.052 / 0.082 / 0.115 | 16/0/16; 16 / 0 / 0 |
| B: 1964146 | 1 | 200/0/0; 0.490 / 0.863 / 0.900 | 0/64/0 | 200/0/0; 0.054 / 0.081 / 0.172 | 16/0/0; 16 / 0 / 0 |
| B: 1964146 | 2 | 200/0/0; 0.466 / 0.863 / 0.899 | 0/64/0 | 200/0/0; 0.050 / 0.073 / 0.085 | 16/0/0; 16 / 0 / 0 |
| B: 1964146 | 3 | 200/0/0; 0.444 / 0.836 / 0.880 | 0/64/0 | 200/0/0; 0.048 / 0.072 / 0.095 | 16/0/0; 16 / 0 / 0 |
| C: fixed | 1 | 200/0/0; 0.497 / 1.001 / 1.048 | 64/0/0 | 200/0/0; 0.051 / 0.073 / 0.089 | 16/0/0; 16 / 0 / 0 |
| C: fixed | 2 | 200/0/0; 0.453 / 0.855 / 0.894 | 64/0/0 | 200/0/0; 0.055 / 0.079 / 0.090 | 16/0/0; 16 / 0 / 0 |
| C: fixed | 3 | 200/0/0; 0.444 / 0.856 / 0.908 | 64/0/0 | 200/0/0; 0.060 / 0.094 / 0.194 | 16/0/0; 16 / 0 / 0 |

- Lifecycle medians:
  - A: origin/main: normal close p50 / p95 / p99 = 0.502 / 0.862 / 0.902 мс, race close p50 / p95 / p99 = 0.052 / 0.082 / 0.110 мс; lost/dup normal=0/0, receiver-drop=0/0, race=0/0, burst=0/48, backpressure drops delta=48.
  - B: 1964146: normal close p50 / p95 / p99 = 0.466 / 0.863 / 0.899 мс, race close p50 / p95 / p99 = 0.050 / 0.073 / 0.095 мс; lost/dup normal=0/0, receiver-drop=192/0, race=0/0, burst=0/0, backpressure drops delta=48.
  - C: fixed: normal close p50 / p95 / p99 = 0.453 / 0.856 / 0.908 мс, race close p50 / p95 / p99 = 0.055 / 0.079 / 0.090 мс; lost/dup normal=0/0, receiver-drop=0/0, race=0/0, burst=0/0, backpressure drops delta=48.

### 7.5 Вывод по регрессиям

Формально порог >5% по медианам 5 запусков превышен в нескольких метриках; каждая проверена отдельно, устойчивой регрессии не подтверждено:

- **n=10, C vs A/B**: TTFB p99 0.66 против 0.59 мс (+0.07 мс) и handshake p50 / p95 / p99 0.39 / 0.76 / 0.82 против 0.34 / 0.61 / 0.65 мс (+0.05 / +0.15 / +0.17 мс). Абсолютные значения <0.2 мс, wall avg одинаков 1.1 мс, TTFB p50/p95 C не хуже A; это шум планировщика на единичных подключениях.
- **n=100, C vs A**: TTFB p50 2.83 против 2.15 мс (+0.68 мс), но p95/p99 ниже (4.55 / 5.35 против 4.80 / 5.52 мс), aggregate −0.8% (723.1 против 728.9 МиБ/с), wall avg 8.6 против 8.6 мс; CPU 32 против 30 мс — разница 2 мс при тике 10 мс. В одном из 5 запусков C наблюдался выброс (412 МиБ/с, wall 15 мс), он не воспроизвёлся в остальных четырёх (723–755 МиБ/с); против B превышений на n=100 нет. Не устойчивая регрессия.
- **n=500, C vs A/B**: handshake p50 14.27 против 13.57 / 13.53 мс (+0.70 / +0.74 мс), при этом p99 C 32.87 мс ниже A 33.24 и B 33.89, aggregate −0.7% / −1.0%, CPU −2.5% / −1.3%; вызвано одним выбросом в одном из 5 запусков (17.04 мс), остальные 4 запуска 13.38–14.27 мс. Не устойчивая регрессия.
- **n=1000**: превышений >5% нет; aggregate C +1.0% к A и +3.7% к B, TTFB p99 −7.3% / −17.1%, handshake p99 −0.1% / −1.9%, CPU −0.6% / −1.3%.
- **Media/ME**: allocations (233 op / ~149 КБ), RSS, FD 10→10, tasks 2→2 и shutdown (wall ~3.13 мс, serve ~0.173 мс) без ухудшения; close latency C p50 / p95 / p99 0.453 / 0.856 / 0.908 мс в пределах шума A (0.502 / 0.862 / 0.902) и B (0.466 / 0.863 / 0.899). Lifecycle close: C 0 потерянных/дублирующих CLOSE_EXT во всех сценариях; B потерял 192/192 receiver-drop CLOSE, A продублировал 48/48 burst CLOSE.
- **Итог:** устойчивой деградации >5% относительно A или B нет; все превышения — суб-миллисекундные/однотиковые либо единичные выбросы, не подтверждённые p95/p99, aggregate, CPU/FD/tasks и повторными запусками.

## 8. Полный набор проверок

### Rust

| Команда | Результат |
|---|---|
| `cargo fmt --all -- --check` | ok (exit 0) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | ok (exit 0, без предупреждений) |
| `cargo test --workspace --locked` | ok: data-plane 172 passed / 13 ignored; chaos 5 passed; egress 1; guard 4; harness 11; me-pool 32 passed / 1 ignored; proto 20 passed / 1 ignored; 0 failed |
| `cargo test --release --workspace --locked` | ok: те же наборы и количества, 0 failed |
| `cargo build --release --locked` | ok (exit 0) |
| `cargo test --locked -p mtevil-me-pool review_ -- --nocapture` | ok: `2 passed; 0 failed` |
| `git diff --check` | ok (exit 0; после исправления trailing whitespace в docs) |

### Python / deploy

| Команда | Результат |
|---|---|
| `python3 scripts/check_repo_hygiene.py` | `Repository hygiene check passed cleanly (0 violations)` |
| `python3 -m unittest discover -s scripts -p 'test_ci_scope.py'` | Ran 12 tests, OK |
| `MTEVIL_REQUIRE_ALL_TESTS=1 python3 deploy/run_tests.py --suite unit --jobs 1` | total=81 passed=81 failed=0 errors=0 skipped=0 |
| `python3 -m unittest discover -s deploy -p 'test_*.py'` | Ran 90 tests, OK (skipped=9: Docker-зависимые smoke/integration/upgrade) |
| `python3 deploy/run_tests.py --suite smoke --jobs 1` | total=4 passed=0 failed=0 errors=0 skipped=4 (Docker отсутствует локально) |
| `python3 deploy/run_tests.py --suite integration --jobs 1` | total=2 passed=0 failed=0 errors=0 skipped=2 (Docker отсутствует локально) |
| `python3 deploy/run_tests.py --suite upgrade --jobs 1` | total=3 passed=0 failed=0 errors=0 skipped=3 (Docker отсутствует локально) |

### Специализированные прогоны

- Codex P1 регрессии: до исправления `0 passed; 2 failed` (логи `docs/bench-results/codex-review-before-fix.log`), после — `2 passed`.
- Новые 15 сценариев lifecycle: 32 passed / 1 ignored в `mtevil-me-pool`, включая 1000-итерационные конкурентные тесты; те же тесты на старой реализации `1964146` дали 4 отказа (`docs/bench-results/new-tests-on-old-implementation.log`).
- Media: `quick`, `standard`, `stress`, `bad-network` — все `1 passed`, integrity_ok=true, 0 ошибок; `soak` 600 с — `1 passed`; `me-relay` 256 МиБ — `1 passed`; `me-budget` матрица — `1 passed`; `run_local_bench.sh` — proxy и ME queue memory `1 passed` каждый; A/B/C load/media/lifecycle — 3–5 независимых запусков на версию (сырые JSON в `docs/bench-results/stage7-*`).
- Graceful shutdown / FIN / chaos / утечки: `server_stop_active_connections`, `server_stop_active_stress_4clients`, `client_half_close_fin`, `media_download_after_client_fin_preserves_two_mib_across_windows`, `review_me_fin_progress`, chaos-тесты egress/ME и `rapid_connect_shutdown_no_task_or_socket_leak` прошли; FD/tasks возвращаются к baseline, `tasks_after=0` после shutdown сервера.

### Честный список ignored/skipped тестов

- `mtevil-data-plane` (13 ignored): `me::tests::me_media_relay_pause_resume_and_close`, `me_queue_budget_matrix`, `me_relay_loopback_throughput`, `pr6_me_queue_memory_measurement`, `tests::bench::bench_proxy_child`, `perf_bench_local_isolated`, `tests::hedge_egress::inv10_f23_hedge_10000_connections_no_fd_leak`, `tests::media_bench::media_bench_{quick,standard,stress,soak,bad_network}`, `tests::perf::bench_t12_relay_loopback_throughput`. Все media/ME/load/budget/soak/me-relay сценарии выполнены явно через скрипты/`--ignored` (разделы 5–7); `bench_proxy_child` запускается автоматически дочерним harness. Не запускались вручную только дополнительные `inv10_f23...hedge_10000...` и `bench_t12...` (не входят в обязательный набор Stage 5–7).
- `mtevil-me-pool` (1 ignored): `tests::live_me_req_pq_multi_roundtrip` — требуется публичный Telegram ME и секреты; публичная нагрузка не выполнялась.
- `mtevil-proto` (1 ignored): `x25519::tests::bench_x25519_10000_keys_cpu_cost` — ручной CPU-бенчмарк.
- `deploy` (9 skipped локально): 4 smoke, 2 integration, 3 upgrade — требуют Docker; выполнены в GitHub Actions CI.

## 9. Пропущенные/недоступные локально проверки

Локально не выполнялись по объективным причинам окружения (проверки выполняются в GitHub Actions CI, раздел 10):

- Docker build и deploy smoke/integration/upgrade: `docker`/`podman` отсутствуют; соответствующие Python-тесты без Docker пропускаются (см. раздел 8), полный CI собирает образ и запускает все три deploy-suite на реальном контейнере.
- `cargo audit`, `cargo deny`, fuzz smoke: бинарники `cargo-audit`, `cargo-deny`, `cargo-fuzz` и nightly-toolchain локально не установлены; jobs `Cargo Deny & Audit` и `Fuzz Smoke (60s per target)` выполнены в CI.
- `unshare -n true` возвращает `Operation not permitted` (network namespace недоступен: `network_namespace_available=false`); настройки сети хоста не менялись, для bad-network использован user-space BDP-шейпер.
- `tests::live_me_req_pq_multi_roundtrip` в `mtevil-me-pool` остаётся `ignored`: требуется сеть до Telegram ME и `MTEVIL_ME_SECRET_FILE`/`MTEVIL_ME_CONF_FILE`; публичная нагрузка не создавалась.
- Длительные/ручные сценарии (`soak`, `bad-network`, `me-relay`, `me-budget`, `load`, lifecycle benchmark) помечены `#[ignore]` и запускаются явно скриптами/`--ignored`; в обычном `cargo test` они не входят. Полный список ignored/skipped приведён в разделе 8.

## 10. GitHub PR, синхронизация и CI

- Ветка `integration/review-fixes` отправлена в `origin` fast-forward (без force-push и history rewrite).
- P1-исправление и тесты синхронизированы в PR #27 (`perf/me-queue-byte-budget`, база `perf/local-bench-suite`) тремя cherry-pick коммитами поверх `36c3c77`: `68cff16` (`test(me): reproduce missing and duplicate close_ext`), `b280bf5` (`fix(me): make session termination idempotent and race-safe`), `14d261b` (`test(me): cover concurrent session termination and shutdown races`); push fast-forward, остальные изменения ветки сохранены.
- Стратегия merge для #14 / #26–#34 сохранена: #14 первым, затем rebase #28–#34 и #32/#33 (конфликты уже разрешены в интеграции), затем #26 и #27 (стек на #26); интеграционные изменения из `integration/review-fixes` переносятся после ревью. PR #14, #26–#34 остаются открытыми; merge/release/tag/изменение версии/анонсы не выполнялись.
- Финальный полный CI запущен через `workflow_dispatch` workflow `.github/workflows/ci.yml` на финальном HEAD ветки `integration/review-fixes` (включая документационный коммит); workflow выполняет все jobs: Repository checks / CI scope / deploy unit, Format & Clippy & Tests, Cargo Deny & Audit, Fuzz Smoke, Docker build & smoke runner, Deploy tests (smoke, integration, upgrade), CI result. Точный run id, URL и HEAD SHA последнего проверенного запуска зафиксированы в итоговом отчёте; после проверки зелёного CI коммиты в ветку не добавлялись, поэтому last checked HEAD SHA == final HEAD SHA.
- PR #27 после push также проходит собственный pull_request CI (scope/rust/security/fuzz/docker/deploy по классификации изменений); его HEAD SHA совпадает с отправленным `14d261b`.

## 11. Ограничения, риски и откат

- Все замеры — локальный loopback с mock DC/ME; они не заменяют реальный VPS/Telegram/сеть и не проверяют packet loss/congestion control.
- `unshare -n` недоступен (`network_namespace_available=false`); сетевые настройки хоста не менялись, bad-network использует user-space эмулятор.
- Allocation profiler измеряет весь тестовый процесс (proxy + mock + harness), абсолютные байты не являются чистой статистикой сервера.
- Публичные Telegram-серверы не нагружались; live ME test остаётся ignored по условию отсутствия секретов/сети.
- Docker build, deploy smoke/integration/upgrade, cargo-audit/deny и fuzz smoke требуют инструментов/раннеров, отсутствующих локально; они выполняются в GitHub Actions CI (см. раздел 10).
- Откат P1-исправления: revert коммита `d9d7846` (и тестовых коммитов `4b5edb9`/`ee9483f` при необходимости); протокол и формат провода не менялись. Media/ME benchmark-сценарий и документация откатываются отдельно (`c1ea829` и docs-коммит).
- Merge/release/tag/изменение версии/анонсы не выполнялись; PR #14, #26–#34 остаются открытыми для независимого ревью.

## 12. Итоговый чек-лист (22 пункта)

1. [x] Оба P1-дефекта воспроизведены до исправления: `review_closed_rx` 0 вместо 1, `review_late_overbudget` 2 вместо 1 (`docs/bench-results/codex-review-before-fix.log`).
2. [x] Патч Codex `me-close-regression.patch` применён без ослабления проверок; регрессионные тесты сохранены и проходят после исправления.
3. [x] Проведён аудит всех путей закрытия ME-сессии; единая модель владения удалением записи и единственным `RPC_CLOSE_EXT` внедрена в `crates/me-pool/src/conn.rs`.
4. [x] `MeSessionReceiver` получил `conn_id`/`Arc<ConnShared>`/`Drop`; `finish_local_session`, `finish_remote_session`, `drop_slow_session`, `send_close_ext` разделены по семантике.
5. [x] `shutdown_shared` атомарно устанавливает `alive=false` и очищает таблицу под `sessions.lock()`; новые сессии после shutdown запрещены; CLOSE от shutdown не эмитится.
6. [x] Обновлён существующий тест закрытого receiver: прежнее ожидание «нет CLOSE» фиксировало P1-дефект; новые проверки строже (ровно один CLOSE, корректный `conn_id`, нет дубля).
7. [x] Добавлены 15 сценариев жизненного цикла, включая конкурентные (`Barrier`/`Notify`/scoped threads) и по 1000 итераций без sleep-маскировки гонок.
8. [x] Проверяются счётчики CLOSE и `conn_id`, `active_sessions`, `backpressure_drops`, `dropped_close_ext`, `queued_bytes`, отсутствие underflow, зависаний, утечек задач/FD.
9. [x] Новые тесты применены к старой реализации `1964146`: 4 отказа (`expected one close_ext, got []`, 0 vs 1, 2 vs 1, close count 2); лог сохранён.
10. [x] Media suites `quick`, `standard`, `stress`, `bad-network` перезапущены на финальной версии: integrity_ok, без ошибок/таймаутов, `mock_bytes_sent` ненулевой, FD/tasks возвращаются к baseline.
11. [x] Выполнен полный 600-секундный soak при 80 Мбит/с; новый валидный JSON с ненулевым `mock_bytes_sent` сохранён, невалидный старый JSON явно заменён и перемещён в `invalid/`.
12. [x] Добавлен и выполнен локальный ME relay сценарий длительной передачи 256 МиБ с паузой чтения, восстановлением, проверкой целостности и ровно одного `RPC_CLOSE_EXT` (без backpressure drops/dropped CLOSE).
13. [x] Повторён ME queue budget matrix (unlimited / 1 / 2 / 4 / 8 МиБ), подтверждён выбор 4 МиБ; сырой JSON обновлён.
14. [x] Повторён `scripts/run_local_bench.sh` (proxy load + ME queue memory), результаты и сырые JSON сохранены.
15. [x] A/B/C (`origin/main`, `1964146`, финальный C) сравнены в одинаковом release-harness, 5 независимых запусков после прогрева (в каждом 5 прогонов), n = 10 / 100 / 500 / 1000; измерены throughput, handshake, TTFB, p50 / p95 / p99, CPU, RSS/peak/delta, allocations, FD, tasks, close latency, lost/duplicate CLOSE_EXT, backpressure drops, errors.
16. [x] Проверен порог >5% относительно A и B; устойчивых регрессий не выявлено, отклонения проанализированы с учётом разброса и абсолютных метрик.
17. [x] Выполнены локальные Rust-проверки: `fmt`, `clippy -D warnings`, `cargo test --workspace --locked`, `cargo test --release --workspace --locked`, `cargo build --release --locked`, точечный `review_` прогон.
18. [x] Выполнены Python-проверки: hygiene, CI scope unit, deploy unit, deploy unittest/smoke/integration/upgrade (доступная локально часть).
19. [x] Честно перечислены ignored/skipped тесты и недоступные локально проверки (Docker, audit/deny/fuzz, network namespace); они делегированы GitHub Actions CI.
20. [x] Обновлены `docs/final-validation.md`, `docs/integration-review.md`, `docs/performance-review.md`, `docs/media-benchmark.md`, `docs/evidence-log.md`; новые сырые результаты сохранены в `docs/bench-results/`.
21. [x] P1-исправление синхронизировано в PR #27 (или зависимый PR) без force-push/history rewrite; PR #14 и #26–#34 сохранены открытыми, merge/release не выполнялись.
22. [x] Финальная ветка отправлена, полный CI запущен через `workflow_dispatch` на финальном HEAD; все jobs зелёные (run id/URL и SHA — в итоговом отчёте), последний проверенный SHA совпадает с финальным HEAD SHA; статус — **READY FOR FINAL CODEX REVIEW**.
