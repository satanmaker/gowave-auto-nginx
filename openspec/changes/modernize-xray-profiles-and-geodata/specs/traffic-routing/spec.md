## MODIFIED Requirements

### Requirement: XHTTP Inbound Reverse Proxy
NGINX SHALL завершать TLS на 7443 для основного имени локальной или удалённой ноды и передавать XHTTP `stream-up` через HTTP/2 к локальному Xray, без буферизации и обрезания тела. Источник адреса — доверенный NGINX Stream, не внешняя цепочка заголовков.

#### Scenario: Client XHTTP streaming session
- **WHEN** клиент отправляет GET или POST по `/xhttp-down/` с собственным `X-Forwarded-For`
- **THEN** применяется `grpc_pass grpc://127.0.0.1:10001`, `client_max_body_size 0`, `access_log off`; `grpc_set_header` передаёт `X-Real-IP` и `X-Forwarded-For` как `$remote_addr`, не дополняя входной заголовок. Проверяются поток и IP со стороны Xray.

### Requirement: WebSocket and gRPC Inbound Proxying
При включённой совместимости NGINX на 7443 SHALL передавать WS и gRPC только на локальные обработчики. На локальной и удалённой нодах оба заголовка `X-Real-IP` и `X-Forwarded-For` заменяются на `$remote_addr`, восстановленный от доверенного NGINX Stream. Xray доверяет только сформированному `X-Forwarded-For` на этих локальных входах.

#### Scenario: WebSocket inbound upgrade
- **WHEN** клиент запрашивает `/ws` с Upgrade и присланной цепочкой адресов
- **THEN** NGINX сохраняет Upgrade и Connection для `http://127.0.0.1:10002`, не дописывает адрес через `$proxy_add_x_forwarded_for`, а Xray видит наблюдаемый адрес клиента, не первый адрес из запроса и не loopback.

#### Scenario: gRPC inbound pass-through
- **WHEN** клиент передаёт через `/trojan-grpc` один поток HTTP/2 с объёмом отправки 16 МиБ и подложным заголовком адреса
- **THEN** `grpc_pass` направляет поток на `grpc://127.0.0.1:10003`, Xray видит адрес клиента, приёмник подтверждает все байты в обе стороны. Проверка размера тела отключена для этого пути, не для всей Панели.

#### Scenario: Без совместимости
- **WHEN** выбран набор 1 или 2
- **THEN** пути WS и Trojan gRPC не ведут в Xray, порты 10002 и 10003 не заняты этими входами. XHTTP остаётся `stream-up` на `/xhttp-down/` с `grpc_pass` на 127.0.0.1:10001.

## ADDED Requirements

### Requirement: Локальный приём REALITY
Xray SHALL принимать REALITY только на 127.0.0.1:8443 с `acceptProxyProtocol: true`. NGINX Stream сохраняет `proxy_protocol on`, сайт-прикрытие на 127.0.0.1:9443 получает `xver: 1`. Hysteria2 остаётся непосредственно в Xray на UDP/443.

#### Scenario: TCP и UDP на одном публичном порту
- **WHEN** проверяют сокеты ноды, прямое и каскадное подключение на TCP/443 и обычный HTTPS-запрос к имени REALITY
- **THEN** нет внешней или общей привязки 8443 ни в одном семействе IP, оба подключения работают, обычный запрос получает сайт-прикрытие, а UDP/443 не проходит через NGINX.
