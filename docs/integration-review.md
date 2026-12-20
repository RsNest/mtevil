# Интеграционное ревью PR #14 и #26–34

Документ фиксирует объединение независимых ветвей, разрешение конфликтов, изменения CI-классификации, порядок merge и результаты проверок. Интеграционная ветка: `integration/review-fixes` (от `main` `e68081f`). Merge в `main` и release не выполнялись.

## 1. Состав серии и зависимости

| PR | Ветка | Зависимость | Роль в серии |
|---|---|---|---|
| #14 | `perf/ci-optimization` | от `main` | CI scope, параллельные deploy-сьюты, Docker cache, release preflight; в повторном ревью усилена классификация чувствительных путей |
| #26 | `perf/local-bench-suite` | от `main` | локальный изолированный load-benchmark (10/100/500/1000), mock DC/ME, fail-closed запуск |
| #27 | `perf/me-queue-byte-budget` | базируется на #26 | байтовый бюджет очереди ME; после Stage 5 изменён на 4 МиБ, исправлено двойное закрытие |
| #28 | `refactor/pr7-adr-boundaries` | от `main` | ADR-007 и карта зависимостей `State` |
| #29 | `refactor/pr7-background-tasks` | от `main` | вынос `background.rs` |
| #30 | `refactor/pr7-access-module` | от `main` | вынос `access.rs` / `AccessStore` |
| #31 | `refactor/pr7-explicit-imports` | от `main` | явные импорты alerts/egress_health/cover |
| #32 | `refactor/pr7-split-me-tests` | от `main` | вынос тестов ME из `me.rs` |
| #33 | `refactor/pr7-split-tests` | от `main` | разнесение `tests.rs` на 13 тематических модулей |
| #34 | `refactor/pr7-explicit-imports-core` | от `main` | явные импорты relay/serve/connect/egress_server/ws_egress/me |
| integration | `integration/review-fixes` | объединение всех | разрешённые конфликты + media/bad-network benchmark + Stage 5/6 исправления + документация |

## 2. Разрешённые конфликты

Конфликты разрешались вручную с сохранением всех изменений; `ours`/`theirs` целиком не применялись.

| Файл/ветки | Причина конфликта | Решение |
|---|---|---|
| `docs/evidence-log.md` (#14, #28–#34, #26, #27) | все ветки дописывали записи в конец файла | сохранены все разделы в хронологическом порядке (PR 2–6, CI, PR 7 шаги 1–7, Stage 2, Stage 3, Stage 5); записи не удалялись. Формулы вида `p50/p95/p99` с десятичными точками заменены на `p50 / p95 / p99`, чтобы гигиена репозитория не принимала их за CIDR-префиксы |
| `crates/data-plane/src/me.rs` (#26/#27 и #32) | #32 вынес встроенный `mod tests` в `me/tests.rs`, а #26/#27 добавили туда ME queue benchmark | оставлены объявления `#[cfg(test)] mod tests;` и `mod me_fin_review_tests;`; benchmark-функции перенесены в `me/tests.rs` (dedent), метаданные `queue_cap_frames`/`queue_cap_bytes` обновлены на константы me-pool; `review_me_fin_progress` остался в `me_fin_review_tests.rs` без дублирования |
| `crates/data-plane/src/tests.rs` (#26/#27, #30, #33, #34) | #33 разнёс тело тестов по `tests/*.rs`; #26 добавил `mod bench`, #29/#31/#34 явные импорты, #30 менял `State.access` | корневой `tests.rs` сохранил общие фикстуры и явные импорты; добавлен `#[path = "bench.rs"] mod bench;`; перенос `sm.access` обновлён в `tests/routing.rs` на `AccessStore::from_snapshot`; все 13 тематических файлов и re-export общих хелперов сохранены |
| `crates/data-plane/src/main.rs` (#14/#29–#34) | пересекались явные импорты и вынос модулей | оставлены `access`, `background`, явные импорты; после объединения убраны дубли/неиспользуемые импорты (`SystemTime`, tokio io в non-test), тестовые импорты перенесены в `tests.rs` |
| `crates/me-pool/src/conn.rs`, `pool.rs` (#27) | база #27 устарела относительно #26 (strict run guard) | ветка #27 перебазирована на обновлённый #26, production-изменения бюджета и тесты перенесены; интеграционная ветка содержит те же исправления |

### Проверка путей benchmark после переноса тестов

- `tests::bench::bench_proxy_child` — найден в списке `cargo test -- --list`; родительский процесс запускает дочерний с `--exact tests::bench::bench_proxy_child --ignored`.
- `me::tests::pr6_me_queue_memory_measurement` и `me::tests::me_queue_budget_matrix` — найдены в списке; дочерние процессы запускаются с `--exact`.
- `scripts/run_local_bench.sh`, `scripts/run_media_bench.sh`, `scripts/run_me_budget_bench.sh` проверяют строку `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;` и наличие выходного JSON; при 0 запущенных тестов скрипт завершается ошибкой (проверено на несуществующем фильтре).
- Дочерний процесс benchmark завершается ошибкой, если не прислал `BENCH_CHILD_READY`/`ME_BUDGET_CHILD`/`ME_RELAY_BENCH`.

## 3. Изменения CI (PR #14)

- `scripts/ci_scope.py`:
  - `crates/data-plane/src/{config,main,access,background}.rs` и подкаталоги с теми же именами выбирают `rust + docker + deploy_unit + deploy_smoke + deploy_integration + deploy_upgrade`;
  - `deploy/**`, `Dockerfile`, `.dockerignore` — полный deploy-набор;
  - `Cargo.toml`/`Cargo.lock` в любом месте, release workflow/скрипты, `.github/workflows/**` и любые неизвестные пути — полный CI (rust, docker, security, fuzz, все deploy-сьюты);
  - `docs/**` (включая `docs/releases/`) — docs-only;
  - diff читается как `git diff --no-renames --name-only -z BASE HEAD --`: удалённые и переименованные файлы представлены обоими путями, смешанные docs+code объединяют выбранные jobs;
  - пустой diff, ошибка git или отсутствие `BASE_SHA` — fail-safe полный CI.
- `scripts/test_ci_scope.py`: 12 тестов, включая явные проверки `config.rs`, `main.rs`, `access.rs`, `background.rs`, `deploy/setup.py`, `Cargo.toml`/`Cargo.lock`, `Dockerfile`, release workflow, неизвестных путей, удаления/переименования, смешанных изменений, fallback и распределения deploy-тестов по suite без потерь и дублей.
- Сохранены: docs-only быстрый путь, параллельные jobs (Rust/security/fuzz/Docker + deploy matrix `smoke/integration/upgrade`), GHA cache Docker, `concurrency` с отменой устаревших запусков на PR, один Docker build на запуск с передачей образа artifact, `touch` исходников в Dockerfile для исключения устаревшего бинарника из dependency-слоя, release preflight.
- Workflow `.github/workflows/media-bench.yml`: ручной `workflow_dispatch` для тяжёлых media/bad-network/soak сьютов, не влияет на обычные PR.

## 4. Проверки и количество тестов

| Набор | `origin/main` | Интеграционная ветка |
|---|---:|---:|
| data-plane unit | 172 passed / 2 ignored (174) | 172 passed / 12 ignored (184) |
| chaos | 5 passed | 5 passed |
| egress | 1 passed | 1 passed |
| guard | 4 passed | 4 passed |
| harness | 11 passed | 11 passed |
| me-pool | 13 passed / 1 ignored | 16 passed / 1 ignored (+3 queue budget tests) |
| proto | 19 passed / 1 ignored | 20 passed / 1 ignored (+1 view-decoder test) |
| `scripts/test_ci_scope.py` | 2 tests | 12 tests |
| deploy unit (`run_tests.py --suite unit`) | — | 81 tests (из 90 всего; 4 smoke, 2 integration, 3 upgrade) |

Существующие 172 passing теста data-plane сохранены (сверка 125 тестовых функций `tests.rs` до/после разнесения: пропавших нет; старый PR 6 micro-benchmark также сохранён в `tests/perf.rs`). Новые 10 ignored-тестов — benchmark/нагрузочные сценарии, они не замедляют обычные PR и запускаются вручную/через workflow.

## 5. Локальные проверки и пропущенные проверки

- Выполнено: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo build --release --locked`, `python3 scripts/check_repo_hygiene.py`, `python3 -m unittest discover -s scripts -p 'test_ci_scope.py'`, `MTEVIL_REQUIRE_ALL_TESTS=1 python3 deploy/run_tests.py --suite unit --jobs 1`.
- Медиа/bad-network/ME benchmark: `scripts/run_media_bench.sh quick|standard|stress|bad-network|soak`, `scripts/run_local_bench.sh`, `scripts/run_me_budget_bench.sh`, `me_relay_loopback_throughput`. Результаты — в `docs/media-benchmark.md`, `docs/performance-review.md`, `docs/evidence-log.md`.
- Пропущено локально по объективным причинам:
  - Docker build, deploy smoke/integration/upgrade — в окружении отсутствуют `docker`/`podman`; эти проверки выполняются в GitHub Actions (полный CI).
  - `cargo audit`, `cargo deny`, fuzz smoke — соответствующие бинарники (`cargo-audit`, `cargo-deny`, `cargo-fuzz`) и nightly toolchain локально не установлены; выполняются в GitHub Actions security/fuzz jobs.
  - Реальный VPS/Telegram/сеть и packet-loss через network namespace — сетевые настройки хоста не изменялись; `unshare -n true` недоступен (зафиксировано `network_namespace_available=false`), использован user-space эмулятор задержки/полосы/BDP-очереди.

## 6. GitHub Actions и порядок merge

### Проверенные SHA и запуски CI

| PR/ветка | HEAD SHA | CI запуск | Результат |
|---|---|---|---|
| #14 `perf/ci-optimization` | `d435d78a3b4a90a36099561eea972916c34db4dd` | https://github.com/RsNest/mtevil/actions/runs/50607972432 | success (все jobs, включая deploy smoke/integration/upgrade) |
| #26 `perf/local-bench-suite` | `506ec0ec65cbfef40fd9dd593c9a98a5762d3e14` | https://github.com/RsNest/mtevil/actions/runs/50607985644 | success |
| #27 `perf/me-queue-byte-budget` | `36c3c7796dbde8e1419c09c42806379d2f3afd3a` | https://github.com/RsNest/mtevil/actions/runs/50610103846 | success |
| #28 `refactor/pr7-adr-boundaries` | `ef72aba3d89789bc3daf63a2ba487cc7752de2ae` | https://github.com/RsNest/mtevil/actions/runs/50605209492 | success |
| #29 `refactor/pr7-background-tasks` | `4535625cdf6854fb9865f9effc0ed4abbbf86b00` | https://github.com/RsNest/mtevil/actions/runs/50605327528 | success |
| #30 `refactor/pr7-access-module` | `55f574043bb0aeb3bdad5a6966f8f31420110a25` | https://github.com/RsNest/mtevil/actions/runs/50605429452 | success |
| #31 `refactor/pr7-explicit-imports` | `2d2257855b0fb3d8cf731d02e27800ae8a095dd5` | https://github.com/RsNest/mtevil/actions/runs/50605654199 | success |
| #32 `refactor/pr7-split-me-tests` | `940d8340cbed1747d5c26063b5790949968f6325` | https://github.com/RsNest/mtevil/actions/runs/50605747970 | success |
| #33 `refactor/pr7-split-tests` | `07b43e9c4983d92b8678dfb2419d50997f9cb748` | https://github.com/RsNest/mtevil/actions/runs/50605896718 | success |
| #34 `refactor/pr7-explicit-imports-core` | `c0cc7c2a5fde5d2366f039ac7a5d77eb5496953f` | https://github.com/RsNest/mtevil/actions/runs/50606215400 | success |
| integration `integration/review-fixes` | `d86874e...` (см. git log ветки) | https://github.com/RsNest/mtevil/actions/runs/50611258844 | success: scope+deploy unit, Format/Clippy/Tests, security (audit/deny), fuzz smoke, Docker build, deploy smoke/integration/upgrade, CI result |

Интеграционный запуск `50611258844` выполнен через `workflow_dispatch` на ветке `integration/review-fixes` и включает все обязательные jobs, в том числе те, что недоступны локально (Docker build, deploy smoke/integration/upgrade, cargo-audit/deny, fuzz smoke). После него добавлен только документационный коммит с фиксацией результатов; его CI-проверка указана в итоговом отчёте.

Порядок последующего merge после независимого ревью Codex:

1. #14 (CI) — самодостаточен; затем rebase остальных на новый `main`.
2. #28 (ADR, docs) и #29 (background), #30 (access), #31/#34 (явные импорты) — после rebase на #14; #31 и #34 не пересекаются по файлам.
3. #32 (ME tests split) и #33 (tests split) — после #29/#30/#31/#34, с разрешением уже подготовленных конфликтов (интеграционная ветка содержит эталонное разрешение).
4. #26 (local bench) и #27 (ME queue budget 4 МиБ, stacked на #26) — #27 после #26.
5. Интеграционные изменения (media/bad-network benchmark, Stage 5/6 исправления, docs) — из `integration/review-fixes`; при необходимости переносятся в соответствующие PR (#26/#27) или отдельным integration PR после ревью.

Ни один PR не мержился и релиз не выпускался. Статусы PR на момент отчёта: #14, #26, #27, #28–#34 — **READY FOR REVIEW** (зелёный CI и локальные проверки; конфликты между независимыми ветками разрешены в `integration/review-fixes`).

## 7. Финальный цикл ревью: P1 lifecycle ME-сессий (2026-12-20)

Codex-ревью интеграции `1964146` выявило два P1-дефекта завершения ME-сессии: пропуск `RPC_CLOSE_EXT` при закрытом receiver и дублирование CLOSE при гонке локального закрытия с поздним overbudget. Оба воспроизведены тестами из `me-close-regression.patch` до исправления (`review_closed_rx`: 0 вместо 1; `review_late_overbudget`: 2 вместо 1; логи в `docs/bench-results/codex-review-before-fix.log`) и исправлены в `crates/me-pool/src/conn.rs` единой моделью владения: запись сессии атомарно удаляет ровно один участник под `sessions.lock()`, и только он инициирует единственный `RPC_CLOSE_EXT` вне lock. `MeSessionReceiver` получил `conn_id`/`Arc<ConnShared>` и `Drop`; `finish_local_session`/`finish_remote_session`/`drop_slow_session` разведены по семантике; `shutdown_shared` атомарно под тем же lock выставляет `alive=false` и очищает таблицу; `dropped_close_ext` учитывает только переполнение outbound-очереди.

Коммиты поверх `1964146`:
- `4b5edb9` `test(me): reproduce missing and duplicate close_ext`;
- `d9d7846` `fix(me): make session termination idempotent and race-safe`;
- `ee9483f` `test(me): cover concurrent session termination and shutdown races`;
- `c1ea829` `test(media): add long-running ME relay pause/resume and close scenario`;
- docs-коммит `docs: record final validation results`.

Добавлено 15 сценариев жизненного цикла (таблица в `docs/final-validation.md`): rx-before-sender, sender-before-rx, одновременный drop rx/tx, close+backpressure, close+overbudget, remote+local close, shutdown+deliver, повторное закрытие, полная outbound-очередь, отмена async-задачи, QuickAck при полной очереди, close с накопленными payload, быстрая+медленная сессия, FIN с задержанным upstream, shutdown 1000 сессий. Конкурентные сценарии используют `Barrier`/`Notify`/scoped threads и выполняют по 1000 итераций; новые тесты применены к старой реализации `1964146` и дали 4 отказа (`docs/bench-results/new-tests-on-old-implementation.log`). Существующий тест `full_queue_returns_reserved_bytes_and_closed_receiver_does_not_underflow` обновлён: его прежняя проверка «нет CLOSE после закрытого receiver» фиксировала P1-дефект; теперь проверяется ровно один CLOSE с корректным `conn_id` и отсутствие дубля.

Также добавлен ME relay media-сценарий `me_media_relay_pause_resume_and_close` (256 МиБ, пауза чтения 1 с с ограниченным буфером 64 КиБ и дополнительным burst 2 МиБ в пределах 4 МиБ бюджета, восстановление, ровно один CLOSE, проверка `active_sessions=0`, `backpressure_drops=0`, `dropped_close_ext=0`, FD/tasks/alloc). Скрипт `scripts/run_media_bench.sh` и ручной `workflow_dispatch` `media-bench.yml` получили suite `me-relay` и вход `me_media_mib`. Полные результаты, A/B/C-сравнение и проверки — в `docs/final-validation.md`, `docs/performance-review.md`, `docs/media-benchmark.md`, `docs/evidence-log.md` и `docs/bench-results/`.

Обновлённые проверки и CI: P1-исправление и тесты синхронизированы в PR #27 тремя fast-forward cherry-pick коммитами (`68cff16`, `b280bf5`, `14d261b`) без force-push; финальная ветка `integration/review-fixes` и PR #27 отправлены в origin, полный CI запущен через `workflow_dispatch` на финальном HEAD (run id/URL и проверенный SHA — в итоговом отчёте). Локально прошли fmt, clippy, debug/release workspace tests (data-plane 172 passed / 13 ignored, me-pool 32 passed / 1 ignored, proto 20 passed / 1 ignored, chaos 5, egress 1, guard 4, harness 11), hygiene, CI scope 12 OK, deploy unit 81/81, deploy unittest 90 OK (9 Docker-skipped); Docker/audit/deny/fuzz и deploy smoke/integration/upgrade делегированы CI. Статус: READY FOR FINAL CODEX REVIEW; merge/release не выполнялись.
