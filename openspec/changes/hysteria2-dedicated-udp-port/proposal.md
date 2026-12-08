# Proposal

## Why

Hysteria2 на UDP/443 не работает у части клиентов: домашние роутеры и правила «block QUIC» в клиентах отбрасывают UDP/443 целиком. Замерено 2026-12-08 на живом стенде: с рабочей станции UDP/443 до сервера не доходит ни один пакет, UDP/8443 доходит и Hysteria2 через него поднимается. Клиент видит это как «TLS unexpected eof», хотя сервер исправен.

## What Changes

- Hysteria2 слушает выделенный UDP-порт **8443** вместо 443; 443 остаётся только TCP.
- Порт задаётся переменной `GOWAVE_HYSTERIA2_PORT`; значение 443 запрещено с понятной ошибкой.
- Тот же порт идёт в Host record, подписку и правило UFW (`8443/udp`), вместо прежнего `443/udp`.
- Подписи мастера и плана называют новый порт.
- Матрица транспортов, тесты Host-проекции и брандмауэра обновлены.

## Capabilities

### New Capabilities

Нет.

### Modified Capabilities

- `traffic-routing`: Hysteria2 терминирует QUIC/TLS на выделенном UDP-порту, а не на 443.
- `vps-security`: брандмауэр открывает именно этот UDP-порт.

## Impact

- `modules/api_client.py`, `modules/firewall.sh`, `assets/security/managed.py`, `modules/i18n.sh`, `tests/cases/matrix.yaml`, `tests/test_firewall.py`, `tests/test_api_client.py`, `tests/test_podman_matrix.py`.
- Публичный UDP/443 больше не занят Hysteria2. Совместимость с уже установленными развёртываниями: переустановка переносит слушатель и правило; старые записи Host на 443 обновляются тем же прогоном.
