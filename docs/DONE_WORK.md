# Done Work

Date: 2026-02-12

Progress Summary
- Part 1: Complete including integration and fixture scan tests.
- Part 2: Complete including Wiremock integration tests.
- Part 3: Headless browser adapter implemented and benchmarks added; only full E2E container/DOM tests remain. CSRF rule is heuristic.
- Remaining tasks count: 2.
- Completion: 43/45 tasks (~96%).

Implemented
- Converted repository to a Cargo workspace and added members for `domain`, `application`, and `adapters/*` crates per Part 1.1.
- Added the domain value objects (IDs, timestamp, enums, locations) per Part 1.2.1.
- Added the domain entities (Project, Scan/ScanStatus, Vulnerability including Part 3 fields) per Part 1.2.2.
- Added the domain AST (nodes, operators, visitor) per Part 1.2.3.
- Added the member chain extraction helper per Part 1.2.4.
- Added intraprocedural taint tracking per Part 1.2.5.
- Added static analysis rules (SQLi and XSS sinks) per Part 1.2.6.
- Added static analyzer service per Part 1.2.7.
- Added domain tests for member chain, taint sources, sinks, and scope behavior per Part 1.2.8.
- Added application outbound ports (clock/id generator/repo/parser/store/event/http client) per Part 1.3.1.
- Added application inbound port for scan project per Part 1.3.2.
- Added scan project use case implementation with static analysis flow per Part 1.3.3.
- Added system clock adapter per Part 1.4.1.
- Added UUID IdGenerator adapter per Part 1.4.2.
- Added filesystem repository adapter per Part 1.4.3.
- Added tree-sitter JS parser adapter per Part 1.4.4.
- Added Postgres vulnerability and event stores per Part 1.4.5.
- Added Postgres migration 0001_initial.sql per Part 1.5.
- Added CLI adapter with `--path`, `--name`, `--db`, `--target-url`, and `--json-out` per Part 1.6.
- Added SQL setup guide for macOS/Windows in `docs/SQL_SETUP.md`.
- Added test plan in `docs/TEST_PLAN.md`.
- Added Part 2 domain payloads and response analysis helpers per 2.1.
- Added Part 2 application outbound ports for attack vector discovery and dynamic store per 2.2.1.
- Added Part 2 dynamic scan use case implementation scaffold per 2.2.2/2.2.3.
- Added application tests for scan orchestration.
- Added reqwest HTTP client adapter per 2.3.1.
- Added simple HTML attack vector discoverer adapter per 2.3.2.
- Added Postgres dynamic store adapter per 2.3.3.
- Added migration 0002_dynamic.sql per 2.4.
- Added fix suggestions in domain per 3.1.
- Added Command Injection, Path Traversal, and CSRF rules per 3.2.
- Added report generator port and Tera report adapter per 3.2.
- Added report generation use case and file processor port + tokio adapter per 3.4.
- Added headless browser port and stub CDP adapter; DOM dynamic use case scaffold per 3.3.
- Added logging adapter (tracing JSON) per 3.5.
- Added Dockerfile, docker-compose, and k8s job manifest per 3.6.
- Added Postgres integration tests using testcontainers (gated by `RUN_DOCKER_TESTS`) for vuln/event/dynamic stores.
- Added fixture app under `tests/fixtures/vulnerable-app` and an end-to-end scan test using real filesystem + parser.
- Added Wiremock-based dynamic scan integration tests.
- Implemented the headless browser CDP adapter using `headless_chrome` (DOM payload reflection check).
- Added Criterion benchmark for static analyzer in `domain/benches/static_analyzer.rs`.

Notes
- CSRF rule uses a heuristic (state-changing route without csrf middleware); framework-aware detection still needed.
- Postgres integration tests require Docker and `RUN_DOCKER_TESTS=1`.
- Headless browser adapter requires a local Chromium/Chrome binary at runtime.

Remaining Tasks
- T2.2 E2E vulnerable app container test
- T3.2 Full E2E including DOM XSS
