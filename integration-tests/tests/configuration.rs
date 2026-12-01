//! # Configuration Integration Tests
//!
//! This module contains integration tests for AWS Workload Credentials Provider's configuration features.
//! These tests verify that configuration options work correctly and affect provider behavior as expected,
//! including health check endpoints and path-based request handling.

mod common;

use common::*;

#[tokio::test]
async fn test_ping_endpoint_health_check() {
    let provider = ProviderProcess::start().await;

    // Test 1: Ping endpoint should work without token
    let response_no_token = provider.make_ping_request().await;
    assert_eq!(response_no_token.status(), 200);

    let body_no_token = response_no_token
        .text()
        .await
        .expect("Failed to read response body");
    assert_eq!(body_no_token, "healthy");

    // Test 2: Ping endpoint should also work with token (token not required for ping)
    let response_with_token = provider.make_ping_request_with_token().await;
    assert_eq!(response_with_token.status(), 200);

    let body_with_token = response_with_token
        .text()
        .await
        .expect("Failed to read response body");
    assert_eq!(body_with_token, "healthy");
}
#[tokio::test]
async fn test_path_based_requests() {
    let secrets = TestSecrets::setup_basic().await;
    let secret_name = secrets.secret_name(&SecretType::Basic);

    let provider = ProviderProcess::start().await;

    // Test path-based request using default path_prefix "/v1/"
    let response_path = provider.make_path_based_request(&secret_name).await;
    assert_eq!(response_path.status(), 200);

    let body_path = response_path
        .text()
        .await
        .expect("Failed to read response body");
    let json_path: serde_json::Value = serde_json::from_str(&body_path).unwrap();
    assert!(json_path["SecretString"]
        .as_str()
        .unwrap()
        .contains("testuser"));
    assert_eq!(json_path["Name"].as_str().unwrap(), secret_name);

    // Compare with regular query-based request to ensure same result
    let query = ProviderQueryBuilder::default()
        .secret_id(&secret_name)
        .build()
        .unwrap();
    let response_query = provider.make_request_raw(&query).await;
    assert_eq!(response_query.status(), 200);

    let body_query = response_query
        .text()
        .await
        .expect("Failed to read response body");
    let json_query: serde_json::Value = serde_json::from_str(&body_query).unwrap();

    // Both methods should return identical secret data
    assert_eq!(json_path["SecretString"], json_query["SecretString"]);
    assert_eq!(json_path["VersionId"], json_query["VersionId"]);
}

/// A config whose ACM certificate directory the provider can't read, as on
/// Windows when only the ACM service account may. On Unix it sits under a
/// mode 0o000 directory; as root, which ignores modes, it is missing instead.
/// The guard restores the mode so the temp directory can be removed.
fn config_with_unreachable_certificate_dir(port: u16) -> (Unlock, String) {
    let dir = tempfile::tempdir().expect("temp dir");
    let locked = dir.path().join("locked");
    let certs = locked.join("certs");
    std::fs::create_dir_all(&certs).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let config = format!(
        r#"
[capabilities.secrets_manager]
enabled = true
http_port = {port}
region = "us-east-1"
validate_credentials = false

[capabilities.acm]
enabled = true

[[capabilities.acm.certificates]]
certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012"
role_arn = "arn:aws:iam::123456789012:role/PlaceholderRole"
certificate_path = '{cert}'
private_key_path = '{key}'
"#,
        cert = certs.join("cert.pem").display(),
        key = certs.join("key.pem").display(),
    );
    if is_root() {
        std::fs::remove_dir_all(&certs).ok();
    }
    (Unlock { dir, locked }, config)
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(target_os = "linux"))]
fn is_root() -> bool {
    false
}

/// Restores the locked directory's mode so its temp directory can be removed.
struct Unlock {
    dir: tempfile::TempDir,
    locked: std::path::PathBuf,
}

impl Drop for Unlock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.locked, std::fs::Permissions::from_mode(0o755));
        }
    }
}

/// `sm start` doesn't check ACM certificate directories: Secrets Manager
/// starts and answers `/ping` though they don't exist.
#[tokio::test]
async fn test_sm_starts_without_access_to_acm_certificate_dirs() {
    let (_dir, config) = config_with_unreachable_certificate_dir(2895);
    let provider = ProviderProcess::start_with_config_content(2895, &config).await;

    let response = provider.make_ping_request().await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "healthy");
}

/// The same config still fails `acm start`'s validation, so the check is
/// skipped only for Secrets Manager.
#[tokio::test]
async fn test_acm_start_still_checks_certificate_dirs() {
    let (unlock, config) = config_with_unreachable_certificate_dir(2896);
    let config_path = unlock.dir.path().join("config.toml");
    std::fs::write(&config_path, config).unwrap();

    let output = tokio::process::Command::new(locate_provider_binary())
        .args(["acm", "start", "--config"])
        .arg(&config_path)
        .output()
        .await
        .expect("run acm start");

    assert!(!output.status.success(), "acm start accepted the config");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Parent directory"), "{stderr}");
}
