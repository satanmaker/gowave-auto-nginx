# Spec Delta

## ADDED Requirements

### Requirement: Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups
The Live VPS E2E runner SHALL verify Cascade routing on real servers (обе двухсерверные схемы — с локальным входом или выходом; опционально три сервера через разрешённые ключи `EXIT_*` в `tools/live_vps/config.py`) across the five Cascade transports using pinned Xray and Mihomo clients consuming real HTTPS subscriptions, proving Exit IP egress, Mihomo/Xray HY2 UDP/443 markers, optional direct/bypass Entry egress, отсутствие прямого выхода при отказе магистрали, and clean teardown.

#### Scenario: Real clients prove Cascade, Mihomo HY2 UDP/443, bypass, and fail-closed outage on live VPS
- **WHEN** the Live VPS runner executes Cascade verification with real Xray and Mihomo clients in 2-server or 3-server (`EXIT_*`) mode
- **THEN** Cascade probes show Exit server egress IP and Entry-to-Exit ingress across the 5 Cascade transports, для Xray и Mihomo отдельно подтверждены входной QUIC на UDP/443 и доставка полезной UDP-нагрузки с уникальной меткой на конечный UDP/443; отказ магистрали не перенаправляет трафик на DIRECT или другой выход.

#### Scenario: Live quota combines direct and Cascade usage for one identity
- **WHEN** проверочный пользователь успешно передаёт трафик по прямой и каскадной записям из HTTPS-подписки и лимит достигается только суммой этих передач
- **THEN** прогон сверяет расход того же ID и статус `LIMITED` в Панели, а после синхронизации нод подтверждает отказ свежих соединений по обеим записям без повторного начисления расхода магистрали. Для Hysteria2 результат по уже открытому QUIC-соединению и окно наблюдения записываются отдельно от отказа свежих соединений и проверки доставки UDP-нагрузки.

#### Scenario: Cascade live run restores or tears down managed state cleanly
- **WHEN** a Live VPS Cascade test finishes or aborts on a failure
- **THEN** rollback or teardown restores Panel profiles, squads, Hosts, and `state.json` cleanly, leaving no leaked credentials or orphaned services.
