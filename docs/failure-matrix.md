# Failure matrix — mtevil

> **Статус:** действует. Сокращённая версия — ADR-000 §7. Каждая строка должна иметь
> покрывающий тест в `tests/inv/` (имя ссылается на INV-xx) или строку `N/A (отсутствует)`
> в отчёте Phase 0 для реализаций без соответствующей функции.
> Механика инъекций — [specs/phase-0.md §9](specs/phase-0.md).

Идентификаторы `F-NN` — канонические ссылки для тестов и отчётов. Инъекционные сценарии
Phase 0 (F1–F10 в phase-0.md §9) — подмножество; столбец «Инъекция» ссылается на них.

## 1. Матрица

| ID | Сбой | Фаза | Ожидаемое поведение | Метрика | INV | Инъекция |
|---|---|---|---|---|---|---|
| F-01 | DNS cover недоступен | PreAuth/PreCommit | фоновый `CoverResolver` (`cover_dns_ttl_secs = 60 с`) сохраняет `last-known-good` → relay без блокировки data-потоков; кэша нет → bounded graceful close | cover_dns_fail | INV-04 | F3 |
| F-02 | DNS timeout (не отказ) | PreAuth/PreCommit | то же, фоновый резолв ограничен `handshake_timeout_secs`, data-потоки не ждут DNS | cover_dns_fail, dns_deadline_exceeded | INV-03, INV-04 | F3 |
| F-03 | Cover connect fail (основная цель) | PreAuth/PreCommit | переход к запасному адресу или одна повторная попытка при временной ошибке единственного адреса, затем graceful close | cover_connect_fail | INV-04 | F9 |
| F-04 | Cover перегрузка/сбой процесса | PreAuth + установленные сессии | новые PreAuth деградируют по INV-04; MTProto-сессии **не страдают** | cover_overload_degrades, mtproto_sessions_survive | INV-07 | F9 |
| F-05 | ME dial fail | PostCommit | close сессии + reconnect клиента; новых bind на мёртвого writer нет | me_dial_fail | INV-05 | F2 |
| F-06 | ME blackhole (падение, без RST) | PostCommit | eviction по совокупности признаков в deadline; сессии закрыты `me_writer_lost` | me_slow_evictions, budget_stall_timeout | INV-03, INV-05 | F1 |
| F-07 | ME writer loss (RST/FIN) | PostCommit | немедленное `me_writer_lost` → закрытие привязанных клиентов | me_writer_lost | INV-05 | F2 |
| F-08 | ME плановая замена writer'а | PostCommit | старый не принимает новых → дренаж/deadline → закрытие | me_drain_forced_close | INV-05 | F2 |
| F-09 | Partial write в клиентский сокет | обе | bounded retry с точного byte-offset, без повторного шифрования | partial_writes | INV-05 | N/A (нагрузка) |
| F-10 | Client FIN | обе | graceful: stop reads → flush → shutdown(WR) → drain inbound (bounded) → close | close_reasons | INV-04, §5.5 | N/A (нагрузка) |
| F-11 | Client RST | обе | очистка ресурсов сессии; в kernel это не app-RST | close_reasons | INV-04 | N/A (нагрузка) |
| F-12 | Budget exhausted (userspace) | PreAuth | relay в cover (дешёвый путь) | budget_refusals | INV-03 | F5 |
| F-13 | Budget exhausted | PostCommit | пауза чтения (backpressure), не разрыв; emergency reserve на служебные пути | budget_refusals, reserve_usage, paused_duration_p99 | INV-03 | F5 |
| F-14 | Emergency reserve exhausted | PostCommit | пути освобождения не требуют бюджета; graceful close по deadline | budget_stall_timeout | INV-03 | F5+F1 |
| F-15 | FD exhaustion на accept / бюджет FD | PreAuth | На старте `effective_max = min(max_connections, (nofile - 128) / 2)` (fail-fast `< 16`); на accept backoff 10 мс..1 с (`EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`), транзиентные `ECONNABORTED`/`ECONNRESET` игнорируются; установленные сессии не страдают (`tests/inv/chaos_egress.rs`) | accept_errors{kind}, effective_max_connections | §6.1 | F4 |
| F-16 | Memory pressure (cgroup) | обе | admission-отказы на PreAuth (→cover); PostCommit — backpressure; OOM — вне инварианта | budget_refusals, process_restarts | INV-03, §6.1 | F5 |
| F-17 | Revoke пользователя | PostCommit | `immediate` (default): close; `grace-drain`: дренаж по deadline | revoked_sessions | §8 | F8 |
| F-18 | Ротация секрета | обе | default `revoke`: старые сессии закрыты; `keep-until-close` — опция | secret_rotations | §8 | F8 |
| F-19 | Clock jump >120 с | PreAuth | CH в skew → cover; готовые сессии не страдают | hello_clock_skew | §5.2 | F6 |
| F-20 | Replay-таблица saturated | PreAuth | sweep; полно → CoverRelay новых CH (fail-safe наружу) | replay_saturated_relays | INV-02 | нагрузка |
| F-21 | Replay: смерть владельца мьютекса | PreAuth | robust mutex `EOWNERDEAD` → recovery → ровно один Accepted из двух CH | replay_owner_died_recoveries | INV-02 | тест барьером |
| F-22 | Replay-файл потерян или повреждён (reboot/crash) | PreAuth | честный рестарт с пустой таблицей (`replay_load_status = corrupted_reinitialized`, событие `replay_table_reinitialized`), атомарный flush `tmp + fsync + rename`, ошибки flush в `replay_flush_failed`; **принятый риск:** остаточное окно повтора ≤ 120 с ограничено проверкой timestamp в FakeTLS, карантин на старте не вводится, чтобы сбой диска не вызывал 2-минутный простой легитимных клиентов | replay_table_reinit, replay_flush_failed | INV-02 | рестарт стенда |
| F-23 | Upstream fail | PostCommit | новые conn на здоровый маршрут (circuit breaker с экспоненциальным backoff `egress_cooldown_base_ms`..`egress_cooldown_max_ms` ×2 ±20% jitter + hedged connect `egress_hedge_ms` = `400` мс в `ordered`; на `direct`/`egress` — конфигурируемый пул кандидатов `dc_media_override` и фоновая самопроверка `dc_self_check` раз в `60 с`); старые дренируются по deadline (`tests/inv/chaos_egress.rs`) | upstream_failover, hedge_started, hedge_won_by_backup, dc_self_check_ok, dc_self_check_failed | §7 | F10 |
| F-24 | Egress partition (loss 100%) / все в cooldown | PostCommit | как F-23 + fail-open проба + фоновый монитор (`30 с` / `5 с` при деградации, ротация DC `2, 4, -2, -4`) ставит и снимает cooldown без жертвы живым клиентом (`tests/inv/chaos_egress.rs`) | upstream_recovery_time, service_recovery_time | §11.2 | F10 |
| F-25 | Config prepare fail на любой стадии | control | drop PrepareSet → автооткат внешних ресурсов; commit не случается | config_prepare_failures | INV-06 | тест-фолт |
| F-26 | Config retire error | control | лог/ретрай, commit не блокируется; reconcile против сирот | config_retire_errors, config_orphans | INV-06 | тест-фолт |
| F-27 | Control API flood + blocking-шторм | control vs data | p99 data plane в пределах +10% или ADR-002 триггер | api_flood_p99_delta | INV-07, §3 | нагрузка |
| F-28 | Cover backend replacement | PreAuth | новые relay-соединения на новый бэкенд; старые доживают | cover_backend_swaps | §8 | нагрузка |
| F-29 | Upgrade процесса под нагрузкой | обе | zero accept-pause (REUSEPORT/SCM_RIGHTS); drain по deadline; forced close **с подсчётом** (`mtevil_forced_close_total`) | accept_pause_ms, drained_sessions, forced_close | §9, INV-10 | F7 |
| F-30 | Watchdog kill (OOM/kill -9) | обе | supervisor restart; сессии теряются честно | process_restarts | INV-10 | chaos |
| F-31 | Guard: подозрительный источник (suspect) / защита `egress` (`MTV3`) | PreAuth | shadow-ban → cover; на `egress`: `MTV3` HMAC-SHA256 + `±30 с` окно + replay-кэш `nonce`, `egress_allow_from` CIDR, лимит неудачных попыток на IP (`egress_max_failed_per_ip`) и отдельный лимит незавершённых handshake | suspects_shadow_banned | guard | нагрузка |
| F-32 | Half-close (client SHUT_WR) | PostCommit | дожитие в drain-семантике §5.5, без преждевременного close | close_reasons | INV-04 | N/A (probe) |
| F-33 | TCP zero window клиента | PostCommit | backpressure по outbound, deadline → graceful close | budget_stall_timeout | INV-03 | netem |
| F-34 | Reordering/dup на пути | обе | корректность FIFO per-client сохраняется | fifo_violations (должно быть 0) | INV-05 | netem |
| F-35 | Lie-пакеты/пробинг под нагрузкой | PreAuth | те же ответы P01–P11, что и без нагрузки | probe_pass_rate_under_load | INV-04, §10 | P11 |
| F-36 | ME-сокет перестал читать/отвечать под нагрузкой (`write_timeout` / `ping_timeout`) | PostCommit | writer/pinger срабатывает по таймауту (`10 с` по умолчанию) → `shutdown_shared` через `watch::channel(false)`, активные сессии получают EOF, пул переподключается без утечки задач/FD | mtevil_me_pool_connected, mtevil_me_pool_degraded | ADR-002 | chaos (`tokio::time::pause`) |
| F-37 | Все ME-сокеты упали одновременно / `core.telegram.org` недоступен | PostCommit | экспоненциальный backoff без tight-loop и crash-loop; при `fallback_to_direct=true` новые сессии прозрачно уходят в Direct; LKG-кэш `proxy-secret`/`proxy-multi.conf` в томе `replay` не затирается повреждённым ответом | mtevil_me_fallback_direct_total, mtevil_me_refresh_errors_total | ADR-002 | unit + live |
| F-38 | Медленный клиент при переполнении очереди ME-сессии | PostCommit | ограниченный канал на сессию с drop + закрытие сессии, `RPC_CLOSE_EXT` через `try_send` с учётом потерь | mtevil_me_backpressure_drops_total, mtevil_me_dropped_close_ext_total | ADR-002 | unit + load (30/100) |
| F-39 | Смешанные версии split: `edge v0.3` (ME) + `egress v0.2.0` (без `MTV4`) | PostCommit | быстрый отказ `MTV4` → отдельный `mtv4_cooldown` (`30 с`) без перевода узла в cooldown для `MTV3`; при `fallback_to_direct=true` немедленный fallback на Direct по `MTV3` | mtevil_me_fallback_direct_total | ADR-002 | live compat (`3a`/`3b`) |

## 2. Правила применения

1. Каждый тест `tests/inv/` ссылается на ID из этой матрицы и на INV-xx в имени.
2. Фаза «PreAuth/PreCommit» vs «PostCommit» определяется по INV-01 (первая запись байта
   протокола в клиентский сокет = коммит).
3. «Bounded» всегда означает: и байт-лимит, и время-лимит; оба параметра — конфиг.
4. Строки, недостижимые для конкретной реализации в Phase 0, в сравнительном отчёте
   помечаются `N/A (отсутствует)` — расхождение семантики документируется (ADR-000 §11.5).
5. Изменение строки матрицы — через ADR, если меняет инвариант; иначе — PR с обновлением
   покрывающих тестов.

## 3. Повторные подключения

| Участок | Что происходит при сбое | Где заканчиваются повторы |
|---|---|---|
| Direct → DC, egress → DC | При нескольких адресах запускается резервная попытка TCP. При одном адресе после временной ошибки возможен один повтор через 40–60 мс. | Общий срок подключения сохраняется. Заголовок DC получает только выбранное соединение. |
| Edge → egress по TCP, WS и WSS | При нескольких узлах действуют стратегия выбора и паузы для недоступных узлов. После общей проверки восстановления до 64 ожидавших подключений одновременно возобновляют дозвон. Для единственного узла действует тот же повтор TCP через 40–60 мс. | Повтор TCP заканчивается до TLS и HTTP Upgrade. Отказ проверки сертификата или отрицательный ACK не запускает этот повтор. |
| Подготовленное соединение WS | При ошибке ввода-вывода во время начального обмена открывается новое соединение в пределах того же срока. Для MTV3 и MTV4 оно получает новый nonce. | До положительного ACK клиентские данные не отправляются. Фоновое пополнение пула после ошибок ждёт 2, 4, 8, 16, затем 30 с с разбросом ±20%. Успех сбрасывает счётчик. |
| Cover | При нескольких адресах часть времени резервируется для следующего. Для единственного адреса возможен один повтор TCP. Сигнал остановки прерывает подключение и отправку начальных байтов. | После начала записи соединение не переносится на другой сервер. До остановки выбранный cover получает исходные байты, включая адресуемый ему ClientHello. Учитывайте это при выборе внешнего сервера и настройке журналов. |
| Пул ME | Ошибка подключения или разрыв за первые 10 с увеличивает паузу с разбросом и меняет адрес при наличии альтернатив. После более длительной работы дозвон возобновляется сразу. | Пул восстанавливает соединения для новых сессий. Клиент получает EOF для потерянной сессии. |

Временными ошибками TCP здесь считаются отказ в подключении, сброс, прерывание системного вызова, отмена соединения сетевым стеком и таймаут, который вернула ОС. Если общий срок уже исчерпан, новой попытки нет. Диагностические проверки измеряют доступность за один вызов. Фоновые проверки повторяются по расписанию.

Проверки в CI включают `tcp_retry_is_transient_only_bounded_and_within_original_deadline`, `stale_warm_reconnect_uses_a_fresh_handshake`, `inv10_f23_ws_stale_warm_retry_does_not_duplicate_client_data`, `short_lived_me_connection_rotates_to_healthy_peer` и `drain_before_cover_does_not_open_backend_or_forward_prefix`.
