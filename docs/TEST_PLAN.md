# Test Plan

This plan covers unit tests, adapter checks, and a manual end-to-end validation path.

## Unit Tests (Domain)

Goal: validate AST helpers, taint tracking, and rules.

Run:

```sh
cargo test -p domain
```

Covers:
- Member chain extraction
- Taint source recognition
- Sink matching
- Scope isolation

## Unit Tests (Application)

Goal: validate scan orchestration and event/vulnerability flow with in-memory ports.

Run:

```sh
cargo test -p application
```

Covers:
- Scan use case creates vulnerabilities
- Scan status updates to completed
- Events are recorded

## Adapter Smoke Checks

Goal: compile and link adapters.

Run:

```sh
cargo check -p filesystem
cargo check -p parser_treesitter_js
cargo check -p vulnstore_postgres
cargo check -p eventstore_postgres
cargo check -p cli
```

## Manual End-to-End (Static)

1. Prepare a sample JS app with a tainted sink:

```js
function handler(req, res) {
  res.send(req.query.id);
}
```

2. Run migrations (see `docs/SQL_SETUP.md`).
3. Run the CLI:

```sh
cargo run -p cli -- --path /path/to/app --name myapp --db postgres://USER:PASS@localhost:5432/DB
```

4. Optional report output (JSON + HTML):

```sh
cargo run -p cli -- --path /path/to/app --db postgres://USER:PASS@localhost:5432/DB --json-out /tmp/scan.json --html-out /tmp/scan.html
```

Expected:
- Scan rows in `scans`
- Vulnerability rows in `vulnerabilities`
- Events in `scan_events`

## Manual End-to-End (Dynamic HTTP)

1. Run migrations including dynamic tables (see `docs/SQL_SETUP.md`).
2. Start a target web app and note its URL.
3. Run the CLI with `--target-url`:

```sh
cargo run -p cli -- --path /path/to/app --db postgres://USER:PASS@localhost:5432/DB --target-url http://localhost:3000
```

Expected:
- Rows in `attack_vectors` and `attack_results`
- Vulnerabilities with `detection_method = DYNAMIC_HTTP` when payloads succeed
