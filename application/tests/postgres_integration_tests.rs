use sqlx::postgres::PgPoolOptions;
use sqlx::Row;
use testcontainers::clients::Cli;
use testcontainers::core::WaitFor;
use testcontainers::images::generic::GenericImage;
use testcontainers::ImageExt;

use application::events::ScanEventRecord;
use application::ports::outbound::dynamic_store::DynamicStore;
use application::ports::outbound::event_store::EventStore;
use application::ports::outbound::vulnerability_store::VulnerabilityStore;
use domain::entities::{ScanStatus, Vulnerability};
use domain::value_objects::{
    AttackType, CodeLocation, DetectionMethod, ProjectId, ScanId, Severity, Timestamp,
    VulnerabilityId,
};

use dynamic_store_postgres::DynamicStorePostgres;
use eventstore_postgres::EventStorePostgres;
use vulnstore_postgres::VulnStorePostgres;

fn postgres_image() -> GenericImage {
    GenericImage::new("postgres", "14-alpine")
        .with_env_var("POSTGRES_USER", "postgres")
        .with_env_var("POSTGRES_PASSWORD", "postgres")
        .with_env_var("POSTGRES_DB", "postgres")
        .with_exposed_port(5432)
        .with_wait_for(WaitFor::message_on_stdout(
            "database system is ready to accept connections",
        ))
}

#[tokio::test]
async fn postgres_adapters_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("RUN_DOCKER_TESTS").is_err() {
        eprintln!("Skipping Postgres integration test; set RUN_DOCKER_TESTS=1 to enable.");
        return Ok(());
    }

    let docker = Cli::default();
    let node = docker.run(postgres_image());
    let port = node.get_host_port_ipv4(5432);
    let db_url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await?;

    sqlx::migrate!("../adapters/vulnstore_postgres/migrations")
        .run(&pool)
        .await?;

    let vuln_store = VulnStorePostgres::new(pool.clone());
    let event_store = EventStorePostgres::new(pool.clone());
    let dynamic_store = DynamicStorePostgres::new(pool.clone());

    let project_id = ProjectId::from_bytes([2; 16]);
    let scan_id = ScanId::from_bytes([3; 16]);
    let vuln_id = VulnerabilityId::from_bytes([4; 16]);
    let ts = Timestamp::from_millis(1_700_000_000_000);

    vuln_store
        .insert_project(project_id, "fixture", "/tmp", ts)
        .await?;
    vuln_store.insert_scan(scan_id, project_id, ts).await?;

    let location = CodeLocation::new(
        "src/app.js".into(),
        12,
        4,
        "res.send(req.query.id)".into(),
    );
    let vuln = Vulnerability::new(
        vuln_id,
        scan_id,
        project_id,
        AttackType::Xss,
        Severity::High,
        DetectionMethod::Static,
        location,
        "reflected taint".into(),
        ts,
    )
    .with_fix("escape output".into(), "use templating".into(), "".into());

    vuln_store.insert_vulnerability(&vuln).await?;
    vuln_store
        .update_scan_status(scan_id, ScanStatus::Completed, Some(ts))
        .await?;

    let event = ScanEventRecord {
        scan_id: scan_id.into(),
        timestamp_ms: ts.as_millis(),
        event_type: "SCAN_COMPLETED".into(),
        payload_json: "{}".into(),
    };
    event_store.record(event).await?;

    dynamic_store
        .insert_attack_vector(scan_id, "{\"vector\":1}".into(), ts)
        .await?;
    dynamic_store
        .insert_attack_result(scan_id, "{\"result\":1}".into(), ts)
        .await?;

    let vulns = vuln_store.list_vulnerabilities_by_scan(scan_id).await?;
    assert_eq!(vulns.len(), 1);

    let events = event_store.list_by_scan(scan_id).await?;
    assert_eq!(events.len(), 1);

    let vector_count: i64 = sqlx::query("SELECT COUNT(*) as count FROM attack_vectors")
        .fetch_one(&pool)
        .await?
        .try_get("count")?;
    let result_count: i64 = sqlx::query("SELECT COUNT(*) as count FROM attack_results")
        .fetch_one(&pool)
        .await?
        .try_get("count")?;

    assert_eq!(vector_count, 1);
    assert_eq!(result_count, 1);

    Ok(())
}
