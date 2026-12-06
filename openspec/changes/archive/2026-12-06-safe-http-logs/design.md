# Design

## Context

`modules/nginx.sh` renders Master HTTP listeners; `gowave-node-auto.sh` renders Worker listeners inside a streamed payload. In both paths, an omitted HTTP log directive can inherit stock NGINX logging. A location-only setting cannot protect HTTP parser failures or server-level returns. The TCP Stream journal is a separate operator feature. `SUB-EDGE-BAD` currently inspects raw request lines, and the Podman and live VPS diagnostic collectors retain free-form command or journal output.

## Goals / Non-Goals

**Goals:** Prevent managed NGINX from writing private HTTP fields in the first place. Keep useful, positive refusal evidence on the serving host and make exported diagnostics safe by construction.

**Non-Goals:** Changing access policy, SNI selection, routes, or upstream service source; administering unrelated vhosts or manually enabled debug logging; rewriting old or rotated logs. Verify repository-managed outputs; do not claim guarantees for independent upstream loggers or unrelated host software.

## Decisions

1. **Separate Stream, normal HTTP, refusal and cover records.** Keep the Stream format and rotation unchanged. Turn off inherited HTTP access logging explicitly where no audit is required. For refusal and cover records, permit only a fixed event name, numeric status and operational fields such as timestamp and restored client address where needed for the cover audit. Classify refusals from the existing decision, not from logging the target, normalized URI, query, request headers, or encoded or hashed variants. Preserve the existing raw-target routing check; its input is not an output field. A server-level refusal must select the safe sink even when it never reaches a location. Turning every log off would lose positive evidence; redacting a stock combined line would leave private data on the host.
2. **Handle request-context errors separately.** Stock NGINX error formatting can append request and upstream context and is not controlled by `log_format`. Keep request-context error output out of persisted sinks on managed HTTP sockets, including the default server context used before Host/location selection. Do not rely on raising severity or on location inheritance. Use the safe access outcome where a request reaches that phase; keep operational evidence through service state and config-validation results. Leave startup/config validation diagnostics available locally where they are not request-context output; do not export their raw text. Do not change unrelated virtual hosts to achieve this.
3. **Select diagnostic facts before serialization.** Podman `diagnostics.py` and live VPS `reporting.py` should request specific properties or reduce input to bounded typed facts close to the source. Accept only expected keys and value types or fixed categories. Represent absent data and failed commands separately; never fall back to raw stdout/stderr, a journal excerpt, a command line or an exception string. Apply the same rule to the envelope around collection and probe failures. Redaction remains defense in depth for other existing report paths, not the boundary for these collectors.
4. **Prove logging behavior on the emitting host.** Capture a fresh file offset or journal cursor before each probe and inspect the new window inside the disposable host. Report sources, window, counts and completeness without copying lines. Keep `SUB-EDGE-BAD`'s existing wire assertions, and require a positive safe event per refusal window. Use distinct synthetic path, query and header markers, including a test Panel prefix and subscription identifier; include accepted traffic, early refusal, parser or upstream errors, plus a deliberately failing collection with contaminated input. Inspect diagnostics, result files and captured failure output. The Stream control still proves a connection record with the expected SNI, address and port.

5. **Проверять сервер по умолчанию для каждого сокета.** При первичной установке управляемый временный ACME-сервер должен безопасно обрабатывать запросы до выбора имени на IPv4 и доступном IPv6. При смене домена он сосуществует с постоянным управляемым сервером порта 80: два `default_server` для одного сокета недопустимы. Безопасная политика задаётся на обоих серверах, а фактический сервер по умолчанию проверяется для каждого адреса. Если безопасную обработку нельзя обеспечить без изменения чужого vhost или возникает конфликт, активация отклоняется с сохранением прежней конфигурации. Не предполагать, что порядок файлов сам обеспечивает эту гарантию.
6. **Ограничивать оболочку диагностик.** Проверка границы включает не только файлы сборщика, но и поля результата, сообщения об ошибках и захваченный вывод при неудаче сбора. Произвольные stdout, stderr и текст исключений не становятся запасным вариантом; разрешённые факты проверяются по типу и допустимым значениям.

## Risks / Trade-offs

- **Less low-level request error detail** → keep safe refusal/response outcomes, NGINX validation results, service state and a documented distinction between connection and HTTP evidence.
- **Master and Worker renderers drift** → verify both effective configurations and runtime records, including HTTP-01 bootstrap/production, default server handling and optional Vision. A successful `nginx -t` is necessary, not proof of safe logging.
- **False pass from empty, rotated or truncated samples** → verify positive audit controls and completeness; record unavailable sources or a lost window as non-passing rather than zero leaks. An intentionally disabled sink is distinct from an unreadable expected sink.

## Migration Plan

Deliver the policy through existing managed NGINX generation and activation paths. Validate the complete generated tree before reload and use existing rollback for failed activation. Do not assume a binary-only update regenerates edge configuration or silently add such a migration. Document which existing operations apply the policy, the intentional change to HTTP/cover log fields, and that restoring an older configuration can restore its earlier logging behavior. Leave retained logs under the operator's existing retention policy.
