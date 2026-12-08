# Tasks

## 1. Продукт

- [x] 1.1 `modules/api_client.py`: функция `hysteria2_port()` с запретом 443 и переменной `GOWAVE_HYSTERIA2_PORT`; inbound и Host record используют её.
- [x] 1.2 `modules/firewall.sh` и `assets/security/managed.py`: политика принимает `hysteria2_port`, открывает `8443/udp`, отдаёт `udp_ports`, учитывает порт в классификации и проверке эффективности.
- [x] 1.3 `modules/i18n.sh`: подписи мастера и плана называют UDP/8443.

## 2. Проверки

- [x] 2.1 `tests/cases/matrix.yaml`: Hysteria2 объявляет `8443/udp` и Host-порт 8443.
- [x] 2.2 `tests/test_podman_matrix.py`: ожидаемый порт Host берется из протокола, а не жёстко 443.
- [x] 2.3 `tests/test_firewall.py`: правила, конфликт, полный и неполный набор проверяются на 8443/udp.
- [x] 2.4 `tests/test_api_client.py`: профиль Hysteria2 собирается на 8443.
- [x] 2.5 Прогнать `tests.test_api_client`, `tests.test_firewall`, `tests.test_preflight`, `tests.test_podman_matrix`, `tests.test_podman_subscriptions`, `tests.test_nonroot_lint`.

## 3. Живая приёмка

- [ ] 3.1 Переустановить живой стенд новым кодом и убедиться, что Hysteria2 слушает 8443/udp и работает с рабочей станции оператора.
- [ ] 3.2 Обновить `docs/BACKLOG.md` и спецификации при архивации изменения.
