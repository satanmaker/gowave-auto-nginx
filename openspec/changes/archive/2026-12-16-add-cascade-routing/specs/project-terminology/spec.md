# Spec Delta

## ADDED Requirements

### Requirement: Canonical bilingual Cascade routing vocabulary and guard exemptions
Глоссарий и проверка терминологии SHALL закреплять `Cascade` / «Каскад», `Entry node` / «Входная нода», `Exit node` / «Выходная нода», `Trunk` / «Магистраль» и запрещать устаревшие синонимы (`Bridge` / «Мост») в действующей документации. Исторический документ остаётся в `FROZEN`, технические сетевые выражения — в `TECHNICAL`. <!-- terminology-guard: allow -->

#### Scenario: Glossary and CI terminology guard pass with frozen research and Podman bridge exemptions
- **WHEN** `docs/GLOSSARY.md` and `tests/test_terminology_guard.py` are evaluated in CI
- **THEN** проверка применяет канонические термины к действующей документации и спецификациям, исключает `docs/BRIDGE_NODE_STUDY.md` через `FROZEN` и не отклоняет сетевые выражения из `TECHNICAL`. <!-- terminology-guard: allow -->
