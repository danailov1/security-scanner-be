use clap::Parser;
use std::path::Path;

use application::ports::inbound::scan_project::ScanProjectUseCase;
use application::ports::outbound::vulnerability_store::VulnerabilityStore;
use application::ports::inbound::report::ReportUseCase;
use application::use_cases::report::ReportUseCaseImpl;
use application::use_cases::dynamic::DynamicScanUseCaseImpl;
use application::use_cases::scan_project::ScanProjectUseCaseImpl;
use domain::rules::{CommandInjectionRule, CsrfRule, PathTraversalRule, SqlInjectionRule, XssRule};
use domain::services::StaticAnalyzerService;

#[derive(Debug, Parser)]
#[command(name = "vulnscanner", version, about = "Static JS vulnerability scanner")]
struct Args {
    #[arg(long)]
    path: String,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    db: String,
    #[arg(long)]
    target_url: Option<String>,
    #[arg(long)]
    json_out: Option<String>,
    #[arg(long)]
    html_out: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    logging_tracing::init_json_logging();

    let repo = filesystem::FilesystemRepository::new();
    let parser = parser_treesitter_js::TreeSitterJsParser::new();
    let store = vulnstore_postgres::VulnStorePostgres::connect(&args.db).await?;
    let events = eventstore_postgres::EventStorePostgres::connect(&args.db).await?;
    let clock = clock_system::SystemClock::new();
    let ids = id_generator_uuid::UuidIdGenerator::new();

    let static_analyzer = StaticAnalyzerService::new(vec![
        Box::new(SqlInjectionRule),
        Box::new(XssRule),
        Box::new(CommandInjectionRule),
        Box::new(PathTraversalRule),
        Box::new(CsrfRule),
    ]);

    let store_for_output = store.clone();

    let dyn_store = dynamic_store_postgres::DynamicStorePostgres::connect(&args.db).await?;
    let http_client = http_client_reqwest::ReqwestHttpClient::new();
    let discoverer = vector_discoverer_simple::SimpleAttackVectorDiscoverer::new();
    let dyn_engine = DynamicScanUseCaseImpl::new(
        http_client,
        discoverer,
        dyn_store,
        store.clone(),
        clock_system::SystemClock::new(),
        id_generator_uuid::UuidIdGenerator::new(),
        5000,
    );

    let file_processor = file_processor_tokio::TokioFileProcessor::new(8);
    let use_case = ScanProjectUseCaseImpl::new(
        repo,
        parser,
        store,
        events,
        clock,
        ids,
        static_analyzer,
        file_processor,
    )
    .with_dynamic(dyn_engine);

    let scan_id = use_case
        .scan_project(
            Path::new(&args.path),
            args.name.clone(),
            args.target_url.clone(),
        )
        .await?;

    if args.json_out.is_some() || args.html_out.is_some() {
        let report_gen = report_html_tera::TeraReportGenerator::new()?;
        let report_use_case = ReportUseCaseImpl::new(
            store_for_output.clone(),
            clock_system::SystemClock::new(),
            report_gen,
        );
        let report = report_use_case.generate_report(scan_id).await?;

        if let Some(out_path) = args.json_out {
            tokio::fs::write(out_path, report.json).await?;
        }

        if let Some(out_path) = args.html_out {
            tokio::fs::write(out_path, report.html).await?;
        }
    }

    Ok(())
}
