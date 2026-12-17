# Приёмка разделения исходников и поставки

Дата проверки: 2026-12-08. Изменение: `separate-source-and-distribution`.

## Опубликованные байты

- Stable: https://github.com/satanmaker/gowave-auto-nginx/releases/tag/v0.2.1
- Dev: https://github.com/satanmaker/gowave-auto-nginx/releases/tag/installer-dev-d52dc90cda50513962ee42538be549b68e06f68c
- Коммит обоих продуктов: `d52dc90cda50513962ee42538be549b68e06f68c`.
- Stable runtime SHA-256: `f1628f4071b34867a5745ab6f5ee697d54bca341de7ba8ab882074463548469f`.
- Stable manifest SHA-256: `e9052e5e6b5a05f40eb7467dcc1225d47d508ad5d01d1931c2d98b54aeea3e45`.
- Dev runtime SHA-256: `867d6a35109f375e027ab82c579832b6d4104bfc55ae0cff81af6ad3bb74689c`.
- Проверка скачивания: все приложенные archive/sidecar/acceptance.json/install.sh скачаны обратно и побайтово совпали с принятыми локальными файлами. Existing v0.2.0 не изменялся; main/develop не перемещались.
- Публичные отчёты приёмки находятся среди файлов соответствующих выпусков. Они содержат суммы исходных result.json, а не только общий вердикт.

## Заключительные проверки исходников

- `python3 tests/run_ci.py --suite nonroot --workers 4`: 4378 тестов, 545 классов, 1198.167 секунды, `OK (skipped=6)`, код 0.
- `python3 -m unittest discover -s tools/tests -q`: 287 тестов, OK.
- Целевые проверки README, загрузчика, сборщика и допуска к публикации: 59 тестов, OK.
- `python3 -m tools.test_map check`: PASS; `python3 tests/run_ci.py --check-completeness`: PASS.
- Живые VPS и отдельные полные наборы root/systemd в этой завершающей фазе не запускались. Поведение доставки с root проверено изолированными тестами и настоящим curl в контейнерной приёмке, не запуском на рабочем хосте.

## Стабильная матрица

Корень локальных результатов: `artifacts/distribution-v021/`. Каждый путь ниже оканчивается `<distribution>/<run-id>/result.json`.

| Топология | Каталог матрицы | Debian 12 | Debian 13 | Ubuntu 24.04 | Ubuntu 26.04 |
|---|---|---|---|---|---|
| aio | matrix-91b641f721324a84900e77a0acf6ed9d | PASS | PASS | PASS | PASS |
| multi-node | matrix-797f08b865014738befaecde4d5b3f7d | PASS | PASS | PASS | PASS |
| panel-only | matrix-9fd73783f46f4c1ab322c757d2d210a8 | PASS | PASS | PASS | PASS |

Это отдельная полная матрица для stable-архива, а не переименованные отчёты dev. Все три процесса завершились с кодом 0. `tools/verify_distribution.py` заново вычислил суммы архива и манифеста и проверил полный объявленный список каждой топологии: PASS, код 0.

Реальная доставка опубликованных stable, exact `v0.2.1` и exact dev проверена в bubblewrap с настоящим HTTPS и доверенными CA. После доставки запускалась намеренно неизвестная команда `--distribution-check`: отказ существующего CLI с кодом 1 подтверждает передачу управления, а не установку сервисов. Неопубликованный dev SHA был отвергнут до исполнения. Функциональную установку доказывает матрица выше.

## Карта сценариев installer-distribution

Здесь указаны методы существующих TestCase; классы зарегистрированы в `tests/run_ci.py`. Привилегированное поведение проверяется внутри одноразового namespace, не на рабочем `/opt` хоста.

| Сценарий | Доказательство |
|---|---|
| Default stable selection | TestIsolatedDelivery.test_stable_delivery_preserves_stdin_arguments_and_exit_code; реальная публичная stable-доставка |
| Exact version selection | TestIsolatedDelivery.test_explicit_release_tag_and_dev_prerelease; публичный exact v0.2.1 |
| Exact development selection | тот же метод; публичный exact dev и отсутствующий SHA |
| Existing Panel channel command | TestIsolatedDelivery.test_documentation_separates_installer_version_and_panel_channel; передача массива CLI |
| Damaged download | DIST-BOOTSTRAP: настоящий curl, испорченные байты, прежний current |
| Wrong release identity | TestIsolatedDelivery.test_manifest_tampering_is_refused |
| Missing assets and network errors | TestIsolatedDelivery.test_missing_asset_and_limited_retries; test_malformed_release_metadata_is_refused_without_traceback |
| Trust is described accurately | TestDistributionBootstrap.test_help_is_available_without_delivery; docs/DISTRIBUTION.md |
| Traversal and links | TestIsolatedDelivery.test_malicious_archives_never_execute_product_code |
| Manifest mismatch | TestIsolatedDelivery.test_manifest_tampering_is_refused |
| Resource limits | TestIsolatedDelivery.test_archive_limits_and_special_headers_are_refused_before_extraction |
| Repeated invocation | TestIsolatedDelivery.test_reuse_and_offline_reentry_keep_exact_version; DIST-BOOTSTRAP |
| Interrupted delivery | TestIsolatedDelivery.test_signal_during_download_cleans_scratch_and_preserves_current |
| Concurrent delivery | TestIsolatedDelivery.test_busy_lock_is_refused_and_corrupt_version_is_not_repaired |
| Unexpected destination | TestIsolatedDelivery.test_conflicting_managed_paths_are_refused_without_network |
| Terminal remains usable | TestIsolatedDelivery.test_stable_delivery_preserves_stdin_arguments_and_exit_code; DIST-BOOTSTRAP |
| Argument forwarding | тот же метод: пробелы и `;` передаются буквально |
| Product exit status | тот же метод: продукт возвращает 23, загрузчик возвращает 23 |
| Help without provisioning | TestDistributionBootstrap.test_help_is_available_without_delivery |
| Unchanged installer content | TestDistributionVerification.test_draft_revision_matches_source_and_changes_only_with_working_bytes |
| Changed installer content | тот же метод: изменение рабочего файла меняет revision |
| Existing checkout survives | TestIsolatedDelivery.test_delivery_preserves_existing_checkout_and_deployment_files |
| Clean VPS quick start | TestReadme.test_quick_start_precedes_contents_and_runs_release_installer; вся stable-матрица |
| Offline reentry | TestIsolatedDelivery.test_reuse_and_offline_reentry_keep_exact_version; DIST-BOOTSTRAP |
| Concurrent pointer switch during reentry | TestIsolatedDelivery.test_running_product_keeps_its_modules_after_current_switch |
| Publication prerequisite | оба README переключены только после публикации stable и обратного скачивания |

## Карта сценариев release-artifacts

| Сценарий | Доказательство |
|---|---|
| Existing source invocation | tests.test_release_artifacts; опубликован отдельный полный source-архив |
| Two artifacts from one commit | source/runtime v0.2.1 с одинаковым полным commit и разными именами/составом |
| Dirty runtime build | TestRuntimeDistribution.test_dirty_and_missing_selection_are_refused |
| Development files remain outside | TestRuntimeDistribution.test_inventory_and_reproducibility; DIST-RUNTIME на 12 ячейках |
| Manifest path attacks | TestRuntimeDistribution.test_invalid_selection_records_are_refused; test_missing_and_linked_payload_are_refused; test_gitlink_payload_is_refused |
| Unlisted new dependency | TestRuntimeMount.test_missing_product_module_cannot_fall_back_to_harness; inventory и запуск из /repo |
| Independent inventory inspection | distribution.json в опубликованном архиве; DIST-RUNTIME читает его в контейнере |
| Payload modification | TestIsolatedDelivery.test_manifest_tampering_is_refused; повторная проверка существующей версии |
| No cyclic digest | TestRuntimeDistribution.test_inventory_and_reproducibility |
| Repeat runtime build | TestRuntimeDistribution.test_inventory_and_reproducibility; две побайтово одинаковые локальные сборки |
| Target commit controls selection | TestRuntimeDistribution.test_target_commit_controls_selection |
| Product cannot fall back to source | TestRuntimeMount.test_runtime_mounts_product_instead_of_the_checkout; DIST-RUNTIME и узкий /harness |
| Supported matrix | таблица 12 завершённых стабильных ячеек выше |
| Manifest digest uses exact archived bytes | inventory/reproducibility tests; TestDistributionVerification; DIST-RUNTIME сравнивает байты на стороне mount |
| Publication independently checks manifest digest | TestDistributionVerification.test_all_reports_agreeing_on_wrong_manifest_are_refused; повторная реальная сверка перед публикацией |
| Rebuilt archive differs | TestDistributionVerification.test_archive_byte_change_is_refused |
| Verification or prerequisites fail | test_incomplete_cell_is_not_reported_as_corruption; test_exact_matrix_passes_and_missing_cell_is_incomplete; test_runtime_probes_alone_cannot_replace_the_complete_suite |
| Stable publication | v0.2.1, шесть файлов; обратное побайтовое скачивание и публичная доставка |
| Development publication | exact SHA prerelease, четыре файла; latest остаётся stable |
| No remote side effects from building | сборщик и verifier ничего не публикуют; теги и выпуски созданы отдельными явными gh/git командами после согласия |

## Границы доказательств

- 12 ячеек доказывают контейнерную приёмку на четырёх поддерживаемых ОС. Отдельная живая VPS-приёмка и перезагрузка реального хоста здесь не запускались.
- Строка `GATE-PREPUSH-PROBE ... FAIL` — собственная отрицательная проба гейта; вердикт ячейки берётся только из result.json.
- Контрольная сумма из GitHub не является независимой подписью издателя.
- Последние изменения README и разработческого verifier не входят задним числом в неизменяемые опубликованные архивы. Новая документация распространяется из текущей ветки; теги фиксируют принятый продукт.
