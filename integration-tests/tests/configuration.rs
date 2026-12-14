//! # Configuration Integration Tests
//!
//! This module contains integration tests for AWS Workload Credentials Provider's configuration features.
//! These tests verify that configuration options work correctly and affect provider behavior as expected,
//! including health check endpoints, path-based request handling, and which certificate directory
//! checks `sm start` and `acm start` run.

mod common;

use common::*;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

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

const ACM_START_TIMEOUT: Duration = Duration::from_secs(10);

/// A config with Secrets Manager on `port` and one ACM certificate in `certs`.
fn config_with_certificate_dir(port: u16, certs: &Path) -> String {
    format!(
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
    )
}

/// Runs `acm start` with `config` and returns its output. Fails the test if
/// the provider doesn't exit within [`ACM_START_TIMEOUT`], since a config
/// that passes validation keeps it running.
async fn run_acm_start(dir: &Path, config: &str) -> std::process::Output {
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config).unwrap();
    let child = tokio::process::Command::new(locate_provider_binary())
        .args(["acm", "start", "--config"])
        .arg(&config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("run acm start");
    tokio::time::timeout(ACM_START_TIMEOUT, child.wait_with_output())
        .await
        .expect("acm start didn't exit within 10s")
        .expect("wait for acm start")
}

/// `sm start` doesn't check ACM certificate directories: Secrets Manager
/// starts and answers `/ping` though they don't exist.
#[tokio::test]
async fn test_sm_starts_when_acm_certificate_dirs_are_missing() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_with_certificate_dir(2895, &dir.path().join("missing"));
    let provider = ProviderProcess::start_with_config_content(2895, &config).await;

    let response = provider.make_ping_request().await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "healthy");
}

/// The same config still fails `acm start`'s validation, so the check is
/// skipped only for Secrets Manager.
#[tokio::test]
async fn test_acm_start_rejects_missing_certificate_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_with_certificate_dir(2896, &dir.path().join("missing"));
    let output = run_acm_start(dir.path(), &config).await;

    assert!(!output.status.success(), "acm start accepted the config");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("does not exist"), "{stderr}");
}

/// The Windows case this skip is for: the certificate directory exists, but
/// opening it is denied, as for the Secrets Manager service when `install.ps1`
/// grants only the ACM service account. Linux has no equivalent: a directory
/// that can't be searched looks missing, which the tests above cover.
#[cfg(windows)]
mod access_denied {
    use super::*;

    /// A certificate directory under `locked/`, with no ACL entries on either,
    /// as when `install.ps1` grants only the ACM service account: this test
    /// process can neither list `locked/` nor open the certificate directory.
    /// (Locking only the certificate directory isn't enough: Windows still lets
    /// a caller that can list its parent read its attributes and open it.)
    /// Drop resets the ACLs so the temp dir can be removed.
    struct LockedCertificateDir {
        dir: tempfile::TempDir,
        locked: PathBuf,
        certs: PathBuf,
    }

    impl LockedCertificateDir {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            // Canonical, so the only thing validation can fail on is access.
            let locked = dunce::canonicalize(dir.path()).unwrap().join("locked");
            let certs = locked.join("certs");
            std::fs::create_dir_all(&certs).unwrap();
            // Drops the inherited entries and adds none; `certs` inherits the change.
            icacls(&locked, &["/inheritance:r"]);
            icacls(&certs, &["/inheritance:r"]);
            let err = dunce::canonicalize(&certs).expect_err("the lock didn't deny access");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
            Self { dir, locked, certs }
        }
    }

    impl Drop for LockedCertificateDir {
        fn drop(&mut self) {
            // The creator owns both directories, so it can rewrite their ACLs.
            for path in [&self.locked, &self.certs] {
                let _ = std::process::Command::new("icacls")
                    .arg(path)
                    .arg("/reset")
                    .output();
            }
        }
    }

    fn icacls(path: &Path, args: &[&str]) {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .expect("run icacls");
        assert!(output.status.success(), "icacls failed: {output:?}");
    }

    #[tokio::test]
    async fn test_sm_starts_without_access_to_acm_certificate_dirs() {
        let locked = LockedCertificateDir::new();
        let config = config_with_certificate_dir(2897, &locked.certs);
        let provider = ProviderProcess::start_with_config_content(2897, &config).await;

        let response = provider.make_ping_request().await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "healthy");
    }

    #[tokio::test]
    async fn test_acm_start_rejects_certificate_dirs_it_cannot_open() {
        let locked = LockedCertificateDir::new();
        let config = config_with_certificate_dir(2898, &locked.certs);
        let output = run_acm_start(locked.dir.path(), &config).await;

        assert!(!output.status.success(), "acm start accepted the config");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Unable to verify parent directory"),
            "{stderr}"
        );
    }
}
