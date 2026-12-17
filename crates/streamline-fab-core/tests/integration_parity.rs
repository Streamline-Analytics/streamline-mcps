//! End-to-end wiremock integration tests covering all major `streamline-fab-core` command groups.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::json;
use std::sync::Arc;
use streamline_fab_core::auth::AuthManager;
use streamline_fab_core::client::{Endpoints, FabricClient};
use streamline_fab_core::config::FabConfig;
use streamline_fab_core::ops::{
    self,
    api::ApiOptions,
    fs::{GetOptions, LsOptions},
    jobs::JobRunOptions,
    tables::TableLoadOptions,
    FabContext,
};
use tempfile::TempDir;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn test_ctx(server: &MockServer) -> (FabContext, TempDir) {
    let tmp = TempDir::new().unwrap();
    let cfg = FabConfig::load_from_dir(tmp.path().to_path_buf()).unwrap();
    let base = server.uri();
    let endpoints = Endpoints {
        fabric: format!("{}/v1", base),
        powerbi: format!("{}/v1.0/myorg", base),
        onelake: base.clone(),
        azure: base,
    };
    let auth = Arc::new(AuthManager::with_static_token("mock-token"));
    let client = FabricClient::with_endpoints(auth, endpoints, false).unwrap();
    (FabContext::new(client, cfg), tmp)
}

#[tokio::test]
async fn end_to_end_fs_export_import_jobs_acls_tables_find_api() {
    let server = MockServer::start().await;

    // Workspaces
    Mock::given(method("GET"))
        .and(path("/v1/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                {"id": "ws-1", "displayName": "Analytics", "type": "Workspace", "capacityId": "cap-1"}
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/workspaces/ws-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "ws-1", "displayName": "Analytics", "type": "Workspace", "capacityId": "cap-1"
        })))
        .mount(&server)
        .await;

    // Items in workspace
    Mock::given(method("GET"))
        .and(path("/v1/workspaces/ws-1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                {"id": "lh-1", "displayName": "SilverLH", "type": "Lakehouse", "workspaceId": "ws-1"},
                {"id": "nb-1", "displayName": "Ingest", "type": "Notebook", "workspaceId": "ws-1"},
                {"id": "sm-1", "displayName": "SalesModel", "type": "SemanticModel", "workspaceId": "ws-1"}
            ]
        })))
        .mount(&server)
        .await;

    // Notebook getDefinition for export
    let sample_ipynb = B64.encode(br#"{"cells":[],"metadata":{}}"#);
    Mock::given(method("POST"))
        .and(path("/v1/workspaces/ws-1/items/nb-1/getDefinition"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "definition": {
                "parts": [
                    {"path": "notebook-content.ipynb", "payload": sample_ipynb, "payloadType": "InlineBase64"}
                ]
            }
        })))
        .mount(&server)
        .await;

    // Notebook updateDefinition for import -f
    Mock::given(method("POST"))
        .and(path("/v1/workspaces/ws-1/items/nb-1/updateDefinition"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "Succeeded"})))
        .mount(&server)
        .await;

    // Job start + status
    Mock::given(method("POST"))
        .and(path("/v1/workspaces/ws-1/items/nb-1/jobs/instances"))
        .and(query_param("jobType", "RunNotebook"))
        .respond_with(
            ResponseTemplate::new(202)
                .insert_header("location", format!("{}/v1/workspaces/ws-1/items/nb-1/jobs/instances/job-42", server.uri())),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/workspaces/ws-1/items/nb-1/jobs/instances/job-42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "job-42",
            "status": "Completed"
        })))
        .mount(&server)
        .await;

    // ACL list
    Mock::given(method("GET"))
        .and(path("/v1/workspaces/ws-1/roleAssignments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{"id": "ra-1", "principal": {"id": "user-1", "type": "User"}, "role": "Admin"}]
        })))
        .mount(&server)
        .await;

    // Delta table _delta_log listing & commit download
    Mock::given(method("GET"))
        .and(path("/ws-1"))
        .and(query_param("resource", "filesystem"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "paths": [
                {"name": "lh-1/Tables/orders/_delta_log/00000000000000000000.json", "isDirectory": "false", "contentLength": "200"}
            ]
        })))
        .mount(&server)
        .await;

    let delta_commit = r#"{"metaData":{"schemaString":"{\"type\":\"struct\",\"fields\":[{\"name\":\"order_id\",\"type\":\"long\",\"nullable\":false}]}"}}"#;
    Mock::given(method("GET"))
        .and(path("/ws-1/lh-1/Tables/orders/_delta_log/00000000000000000000.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(delta_commit))
        .mount(&server)
        .await;

    // Table load
    Mock::given(method("POST"))
        .and(path("/v1/workspaces/ws-1/lakehouses/lh-1/tables/orders/load"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "Loaded"})))
        .mount(&server)
        .await;

    // Labels bulkSetLabels
    Mock::given(method("POST"))
        .and(path("/v1/admin/items/bulkSetLabels"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "Succeeded"})))
        .mount(&server)
        .await;

    let (ctx, tmp) = test_ctx(&server).await;

    // 1. ls root with -a includes virtual workspaces
    let root_ls = ops::fs::ls(&ctx, Some("/"), &LsOptions { long: true, all: true, query: None })
        .await
        .unwrap();
    let names: Vec<&str> = root_ls.as_array().unwrap().iter().filter_map(|v| v["name"].as_str()).collect();
    assert!(names.contains(&"Analytics.Workspace"));
    assert!(names.contains(&".capacities"));

    // 2. exists & get with JMESPath
    assert!(ops::fs::exists(&ctx, "/Analytics.Workspace/Ingest.Notebook").await.unwrap());
    let ws_id = ops::fs::get(
        &ctx,
        "/Analytics.Workspace",
        &GetOptions { query: Some("id".to_string()), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(ws_id, json!("ws-1"));

    // 3. export -> disk -> import roundtrip
    let export_dir = tmp.path().join("exports");
    let exp = ops::fs::export(&ctx, "/Analytics.Workspace/Ingest.Notebook", &export_dir, false, None, true)
        .await
        .unwrap();
    assert_eq!(exp["files_written"], 1);
    let exported_item_dir = export_dir.join("Ingest.Notebook");
    assert!(exported_item_dir.join("notebook-content.ipynb").exists());

    let imp = ops::fs::import(&ctx, "/Analytics.Workspace/Ingest.Notebook", &exported_item_dir, None, true)
        .await
        .unwrap();
    assert_eq!(imp["action"], "updated");

    // 4. job run with wait
    let job = ops::jobs::start_or_run(
        &ctx,
        "/Analytics.Workspace/Ingest.Notebook",
        &JobRunOptions { wait: true, polling_interval_secs: Some(1), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(job["status"], "Completed");

    // 5. acl ls
    let acls = ops::acls::ls(&ctx, "/Analytics.Workspace", None).await.unwrap();
    assert_eq!(acls.as_array().unwrap().len(), 1);

    // 6. table schema & table load
    let schema = ops::tables::schema(&ctx, "/Analytics.Workspace/SilverLH.Lakehouse/Tables/orders")
        .await
        .unwrap();
    assert_eq!(schema["schema"]["fields"][0]["name"], "order_id");

    let loaded = ops::tables::load(
        &ctx,
        "/Analytics.Workspace/SilverLH.Lakehouse/Tables/orders",
        &TableLoadOptions {
            file: "Files/orders.parquet".to_string(),
            extension: None,
            mode: "overwrite".to_string(),
            format: Some("Parquet".to_string()),
        },
    )
    .await
    .unwrap();
    assert_eq!(loaded["status"], "Loaded");

    // 7. label set
    let lbl = ops::labels::set(&ctx, "/Analytics.Workspace/SalesModel.SemanticModel", "Confidential")
        .await
        .unwrap();
    assert_eq!(lbl["status"], "Succeeded");

    // 8. parallel find
    let found = ops::find::find(&ctx, "silver", &["type=Lakehouse".to_string()], None)
        .await
        .unwrap();
    assert_eq!(found.as_array().unwrap().len(), 1);
    assert_eq!(found[0]["path"], "/Analytics.Workspace/SilverLH.Lakehouse");

    // 9. raw api with JMESPath
    let raw_api = ops::api::request(
        &ctx,
        "workspaces",
        &ApiOptions {
            query: Some("text.value[0].displayName".to_string()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(raw_api, json!("Analytics"));

    // 10. desc lists all 51 v1.9.0 item types
    let d = ops::describe::describe(None, "/").unwrap();
    assert_eq!(d["itemTypeCount"], 51);
}

#[test]
fn security_sanitizers_block_traversal_and_unsafe_names() {
    use streamline_fab_core::ops::onelake::{sanitize_relative_path, sanitize_single_filename};

    assert!(sanitize_single_filename("Valid Report 2026").is_ok());
    assert!(sanitize_single_filename("").is_err());
    assert!(sanitize_single_filename("..").is_err());
    assert!(sanitize_single_filename("../escape").is_err());
    assert!(sanitize_single_filename("/etc/passwd").is_err());
    assert!(sanitize_single_filename(r"C:\Windows\System32").is_err());

    assert!(sanitize_relative_path("a/b/c.json").is_ok());
    assert!(sanitize_relative_path("").is_err());
    assert!(sanitize_relative_path("a/../../evil").is_err());
    assert!(sanitize_relative_path(r"a\..\evil").is_err());
    assert!(sanitize_relative_path("C:/evil").is_err());
}

