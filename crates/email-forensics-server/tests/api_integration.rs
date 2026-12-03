use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use email_forensics_server::{application, application_with_editor, bind_loopback};
use serde_json::Value;
use tower::ServiceExt;

const ADDRESS: &str = "127.0.0.1:4317";
const LAUNCH_KEY: &str = "test-only-launch-key-with-sufficient-entropy";
const MESSAGE: &[u8] = b"From: Finance <finance@example.test>\r\nReply-To: fraud@example.invalid\r\nTo: analyst@example.test\r\nSubject: Payment review\r\nMessage-ID: <case-1@example.test>\r\nDate: Tue, 12 Nov 2024 09:15:00 +0000\r\nReceived: from relay.example.test (relay.example.test [192.0.2.4])\r\n\tby mx.example.test with ESMTPS; Tue, 12 Nov 2024 09:16:00 +0000\r\nAuthentication-Results: mx.example.test; spf=fail smtp.mailfrom=example.test;\r\n\tdkim=pass header.d=example.test; dmarc=fail header.from=example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer-boundary\"\r\n\r\n--outer-boundary\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease review the payment.\r\n--outer-boundary\r\nContent-Type: application/octet-stream; name=\"proof.bin\"\r\nContent-Disposition: attachment; filename=\"proof.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nc3ludGhldGljIGF0dGFjaG1lbnQ=\r\n--outer-boundary--\r\n";

fn app() -> axum::Router {
    application(ADDRESS.parse().unwrap(), LAUNCH_KEY.into(), None, false).unwrap()
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Body,
    headers: &[(&str, String)],
) -> axum::response::Response {
    let mut req = Request::builder().method(method).uri(path);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        req = req.header("host", ADDRESS);
    }
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        req = req.header(*name, value);
    }
    app.clone().oneshot(req.body(body).unwrap()).await.unwrap()
}

async fn json(response: axum::response::Response) -> Value {
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/json"
    );
    serde_json::from_slice(
        &to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn session(app: &axum::Router) -> String {
    let response = send(
        app,
        "POST",
        "/api/v1/session",
        Some(LAUNCH_KEY),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    json(response).await["token"].as_str().unwrap().to_owned()
}

async fn child_session(app: &axum::Router, parent: &str) -> String {
    let response = send(
        app,
        "POST",
        "/api/v1/session",
        Some(parent),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    json(response).await["token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn listener_and_router_reject_non_loopback_and_rebinding_inputs() {
    match bind_loopback(0).await {
        Ok(listener) => assert!(listener.local_addr().unwrap().ip().is_loopback()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!(
                "loopback bind check unavailable in this sandbox; run with local socket permission"
            );
        }
        Err(error) => panic!("loopback listener failed unexpectedly: {error}"),
    }
    assert!(
        application(
            "0.0.0.0:4317".parse().unwrap(),
            LAUNCH_KEY.into(),
            None,
            false
        )
        .is_err()
    );
    assert!(
        application(
            "192.0.2.10:4317".parse().unwrap(),
            LAUNCH_KEY.into(),
            None,
            false
        )
        .is_err()
    );
    if let Ok(address) = "[::1]:4317".parse() {
        assert!(application(address, LAUNCH_KEY.into(), None, false).is_ok());
    }

    let app = app();
    let token = session(&app).await;
    for host in [
        "",
        "attacker.example:4317",
        "127.0.0.1:9999",
        "127.0.0.1.evil:4317",
        "localhost:4317",
    ] {
        let response = send(
            &app,
            "GET",
            "/api/v1/health",
            Some(&token),
            Body::empty(),
            &[("host", host.into())],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "Host {host}");
    }
    let forwarded = send(
        &app,
        "GET",
        "/api/v1/health",
        Some(&token),
        Body::empty(),
        &[("x-forwarded-host", "attacker.example".into())],
    )
    .await;
    assert_eq!(
        forwarded.status(),
        StatusCode::OK,
        "forwarding headers are ignored, not trusted"
    );
    for origin in ["https://attacker.example", "null"] {
        let response = send(
            &app,
            "GET",
            "/api/v1/health",
            Some(&token),
            Body::empty(),
            &[("origin", origin.into())],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "Origin {origin}");
    }
    let cross_site = send(
        &app,
        "POST",
        "/api/v1/evidence",
        Some(&token),
        Body::empty(),
        &[("sec-fetch-site", "cross-site".into())],
    )
    .await;
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    let preflight = send(
        &app,
        "OPTIONS",
        "/api/v1/evidence",
        Some(&token),
        Body::empty(),
        &[("origin", "https://attacker.example".into())],
    )
    .await;
    assert_eq!(preflight.status(), StatusCode::FORBIDDEN);
    let same_origin = send(
        &app,
        "GET",
        "/api/v1/health",
        Some(&token),
        Body::empty(),
        &[("origin", format!("http://{ADDRESS}"))],
    )
    .await;
    assert_eq!(same_origin.status(), StatusCode::OK);
    assert!(
        !same_origin
            .headers()
            .contains_key("access-control-allow-origin")
    );
    let duplicate_host = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/health")
                .header("host", ADDRESS)
                .header("host", ADDRESS)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_host.status(), StatusCode::FORBIDDEN);

    let development = application(ADDRESS.parse().unwrap(), LAUNCH_KEY.into(), None, true).unwrap();
    let allowed_preflight = send(
        &development,
        "OPTIONS",
        "/api/v1/evidence",
        None,
        Body::empty(),
        &[
            ("origin", "http://127.0.0.1:4200".into()),
            ("access-control-request-method", "POST".into()),
            (
                "access-control-request-headers",
                "authorization, content-type, x-evidence-name".into(),
            ),
        ],
    )
    .await;
    assert_eq!(allowed_preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        allowed_preflight.headers()["access-control-allow-origin"],
        "http://127.0.0.1:4200"
    );
    assert!(
        !allowed_preflight
            .headers()
            .contains_key("access-control-allow-credentials")
    );
    let bad_preflight = send(
        &development,
        "OPTIONS",
        "/api/v1/evidence",
        None,
        Body::empty(),
        &[
            ("origin", "http://127.0.0.1:4200".into()),
            ("access-control-request-method", "POST".into()),
            (
                "access-control-request-headers",
                "authorization, x-evil".into(),
            ),
        ],
    )
    .await;
    assert_eq!(bad_preflight.status(), StatusCode::FORBIDDEN);
    let dev_token = session(&development).await;
    let dev_request = send(
        &development,
        "GET",
        "/api/v1/health",
        Some(&dev_token),
        Body::empty(),
        &[("origin", "http://127.0.0.1:4200".into())],
    )
    .await;
    assert_eq!(dev_request.status(), StatusCode::OK);
    assert_eq!(
        dev_request.headers()["access-control-allow-origin"],
        "http://127.0.0.1:4200"
    );
    let dev_origin_in_production = send(
        &app,
        "GET",
        "/api/v1/health",
        Some(&token),
        Body::empty(),
        &[("origin", "http://127.0.0.1:4200".into())],
    )
    .await;
    assert_eq!(dev_origin_in_production.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn launch_credential_is_one_time_and_duplicate_credentials_are_rejected() {
    let app = app();
    let token = session(&app).await;
    let replay = send(
        &app,
        "POST",
        "/api/v1/session",
        Some(LAUNCH_KEY),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let sibling = child_session(&app, &token).await;
    assert_ne!(sibling, token);
    let duplicate_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/session")
                .header("host", ADDRESS)
                .header("authorization", format!("Bearer {token}"))
                .header("authorization", format!("Bearer {sibling}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_auth.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn hostile_names_are_never_used_as_filesystem_paths_and_references_fail_closed() {
    let app = app();
    let token = session(&app).await;
    let source_hash = email_forensics::sha256_hex(MESSAGE);
    for name in [
        "../sentinel.eml",
        "/tmp/sentinel.eml",
        "C:\\Windows\\win.ini",
        "bad\0name.eml",
    ] {
        let response = send(
            &app,
            "POST",
            "/api/v1/evidence",
            Some(&token),
            Body::from(MESSAGE),
            &[
                ("content-type", "application/octet-stream".into()),
                ("x-evidence-name", STANDARD.encode(name)),
            ],
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "filename {name:?}"
        );
    }
    let missing_ref = send(
        &app,
        "GET",
        "/api/v1/evidence-references/unknown",
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(missing_ref.status(), StatusCode::NOT_FOUND);
    let missing_path = send(
        &app,
        "GET",
        "/api/v1/evidence/file%3A%2F%2F%2Fetc%2Fpasswd/source",
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(missing_path.status(), StatusCode::NOT_FOUND);
    assert_eq!(email_forensics::sha256_hex(MESSAGE), source_hash);
}

#[tokio::test]
async fn hostile_attachment_filename_remains_metadata_and_download_name_is_constant() {
    let app = app();
    let token = session(&app).await;
    let hostile_filename = "../../<img src=x onerror=alert(1)>.txt";
    let message = format!(
        "From: analyst@example.test\r\nSubject: hostile filename\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"{hostile_filename}\"\r\nContent-Transfer-Encoding: base64\r\n\r\ndGVzdA==\r\n--b--\r\n"
    );
    let original = message.as_bytes();
    let original_hash = email_forensics::sha256_hex(original);
    let uploaded = send(
        &app,
        "POST",
        "/api/v1/evidence",
        Some(&token),
        Body::from(original.to_vec()),
        &[
            ("content-type", "application/octet-stream".into()),
            ("x-evidence-name", STANDARD.encode("hostile.eml")),
        ],
    )
    .await;
    assert_eq!(uploaded.status(), StatusCode::CREATED);
    let metadata = json(uploaded).await;
    let id = metadata["id"].as_str().unwrap();
    let attachments = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/attachments"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(attachments[0]["filename"], hostile_filename);
    let attachment_id = attachments[0]["reference"]["context"]["attachment_id"]
        .as_str()
        .unwrap();
    let extracted = send(
        &app,
        "POST",
        &format!("/api/v1/evidence/{id}/attachments/{attachment_id}/extract"),
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(extracted.status(), StatusCode::OK);
    assert_eq!(
        extracted.headers()["content-disposition"],
        "attachment; filename=\"extracted.bin\""
    );
    assert_eq!(
        to_bytes(extracted.into_body(), 32).await.unwrap().as_ref(),
        b"test"
    );
    let source = send(
        &app,
        "GET",
        &format!("/api/v1/evidence/{id}/source"),
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(
        to_bytes(source.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .as_ref(),
        original
    );
    assert_eq!(email_forensics::sha256_hex(original), original_hash);
}

#[tokio::test]
async fn bounded_imports_reject_oversize_and_excessive_mime_part_inputs() {
    let app = app();
    let token = session(&app).await;
    let too_large = vec![b'x'; email_forensics_server::MAX_BYTES + 1];
    let response = send(
        &app,
        "POST",
        "/api/v1/evidence",
        Some(&token),
        Body::from(too_large),
        &[
            ("content-type", "application/octet-stream".into()),
            ("x-evidence-name", STANDARD.encode("large.eml")),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let mut multipart = b"From: analyst@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n".to_vec();
    for _ in 0..4098 {
        multipart.extend_from_slice(b"--b\r\n\r\n");
    }
    multipart.extend_from_slice(b"--b--\r\n");
    let response = send(
        &app,
        "POST",
        "/api/v1/evidence",
        Some(&token),
        Body::from(multipart),
        &[
            ("content-type", "application/octet-stream".into()),
            ("x-evidence-name", STANDARD.encode("many-parts.eml")),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let health = send(
        &app,
        "GET",
        "/api/v1/health",
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(
        health.status(),
        StatusCode::OK,
        "rejected bounded inputs must not terminate the service"
    );
}

#[tokio::test]
async fn health_version_unknown_routes_and_session_auth_have_consistent_contracts() {
    let app = app();
    let unauthorised = send(&app, "GET", "/api/v1/version", None, Body::empty(), &[]).await;
    assert_eq!(unauthorised.status(), StatusCode::UNAUTHORIZED);
    let token = session(&app).await;
    let health = json(
        send(
            &app,
            "GET",
            "/api/v1/health",
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(health["status"], "ok");
    let version = json(
        send(
            &app,
            "GET",
            "/api/v1/version",
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(version["product"], "Email Forensics");
    assert_eq!(version["api"], 1);
    assert!(version["version"].as_str().is_some());
    let unknown = send(
        &app,
        "GET",
        "/api/v1/not-a-route",
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        json(unknown).await["error"],
        "Object not found in this session."
    );
    let unauthorised_import =
        send(&app, "POST", "/api/v1/evidence", None, Body::empty(), &[]).await;
    assert_eq!(unauthorised_import.status(), StatusCode::UNAUTHORIZED);
    for (method, path) in [
        ("GET", "/api/v1/evidence"),
        ("GET", "/api/v1/evidence/id/source"),
        ("GET", "/api/v1/evidence/id/headers"),
        ("GET", "/api/v1/evidence/id/authentication"),
        ("GET", "/api/v1/evidence/id/mime"),
        ("GET", "/api/v1/evidence/id/attachments"),
        ("POST", "/api/v1/evidence/id/analyse"),
        ("GET", "/api/v1/evidence-references/reference"),
    ] {
        let response = send(&app, method, path, None, Body::empty(), &[]).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn actual_http_pipeline_imports_inspects_analyzes_and_resolves_fixture() {
    let app = app();
    let health = send(&app, "GET", "/api/v1/health", None, Body::empty(), &[]).await;
    assert_eq!(
        health.status(),
        StatusCode::UNAUTHORIZED,
        "health is behind the API session guard in the current router"
    );
    let token = session(&app).await;

    let original_hash = email_forensics::sha256_hex(MESSAGE);
    let response = send(
        &app,
        "POST",
        "/api/v1/evidence",
        Some(&token),
        Body::from(MESSAGE),
        &[
            ("content-type", "application/octet-stream".into()),
            ("x-evidence-name", STANDARD.encode("suspicious.eml")),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let metadata = json(response).await;
    let id = metadata["id"].as_str().unwrap();
    assert_eq!(metadata["name"], "suspicious.eml");
    assert_eq!(metadata["sha256"], original_hash);
    assert_eq!(metadata["md5"], email_forensics::md5_hex(MESSAGE));
    assert_eq!(metadata["size"], MESSAGE.len());
    assert_eq!(metadata["subject"], "Payment review");
    assert_eq!(metadata["sender"], "Finance <finance@example.test>");
    assert_eq!(metadata["format"], "internet_message");

    let headers = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/headers"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    let fields = headers.as_array().unwrap();
    assert!(
        fields.iter().any(|h| h["name"] == "Received"
            && h["value"].as_str().unwrap().contains("by mx.example.test"))
    );
    assert!(fields.iter().any(|h| h["name"] == "Authentication-Results"));
    assert!(fields.iter().any(|h| h["name"] == "Content-Type"));

    let relevant = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/relevant-headers"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert!(
        relevant
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["name"] == "Reply-To")
    );
    let auth = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/authentication"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert!(
        auth.as_array()
            .unwrap()
            .iter()
            .any(|h| h["name"] == "Authentication-Results")
    );
    let routing = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/routing"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(routing.as_array().unwrap().len(), 1);
    assert_eq!(routing[0]["from"], "relay.example.test");
    assert_eq!(routing[0]["by"], "mx.example.test");
    assert_eq!(routing[0]["protocol"], "ESMTPS");
    assert_eq!(
        routing[0]["reference"]["context"]["header_name"],
        "Received"
    );

    let raw = send(
        &app,
        "GET",
        &format!("/api/v1/evidence/{id}/source"),
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    let raw = to_bytes(raw.into_body(), 8 * 1024 * 1024).await.unwrap();
    assert_eq!(raw.as_ref(), MESSAGE);
    let structured = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/headers/structured"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert!(structured.as_str().unwrap().contains("dmarc=fail"));
    assert!(structured.as_str().unwrap().contains("spf=fail"));

    let mime = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/mime"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert!(mime.as_array().unwrap().len() >= 3);
    assert!(
        mime.as_array()
            .unwrap()
            .iter()
            .any(|part| part["media_type"] == "multipart/mixed")
    );
    assert_eq!(mime[0]["boundary"], "outer-boundary");
    let delimiters = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/mime/boundaries"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(delimiters.as_array().unwrap().len(), 3);
    assert_eq!(
        delimiters[0]["start"],
        MESSAGE
            .windows(b"--outer-boundary".len())
            .position(|w| w == b"--outer-boundary")
            .unwrap()
    );
    assert!(
        delimiters[0]["structured_end"].as_u64().unwrap()
            > delimiters[0]["structured_start"].as_u64().unwrap()
    );
    assert_eq!(delimiters[2]["closing"], true);
    assert_eq!(delimiters[0]["closing"], false);
    assert_eq!(delimiters[1]["closing"], false);
    let structured = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/headers/structured"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    let structured = structured.as_str().unwrap().as_bytes();
    let close = &delimiters[2];
    assert_eq!(
        &structured[close["structured_start"].as_u64().unwrap() as usize
            ..close["structured_end"].as_u64().unwrap() as usize],
        b"--outer-boundary--"
    );

    let attachments = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/attachments"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    let attachment = &attachments.as_array().unwrap()[0];
    assert_eq!(attachment["filename"], "proof.bin");
    assert_eq!(attachment["decoded_size"], b"synthetic attachment".len());
    let attachment_id = attachment["reference"]["context"]["attachment_id"]
        .as_str()
        .unwrap();
    let extracted = send(
        &app,
        "POST",
        &format!("/api/v1/evidence/{id}/attachments/{attachment_id}/extract"),
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(extracted.status(), StatusCode::OK);
    assert_eq!(
        extracted.headers()["x-content-sha256"],
        email_forensics::sha256_hex(b"synthetic attachment")
    );
    assert_eq!(
        to_bytes(extracted.into_body(), 1024)
            .await
            .unwrap()
            .as_ref(),
        b"synthetic attachment"
    );

    let payload_ref = attachment["reference"]["id"].as_str().unwrap();
    let payload_resolution = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence-references/{payload_ref}"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    let payload_location = &payload_resolution["reference"]["location"]["Exact"]["bytes"];
    let payload_start = payload_location["start"].as_u64().unwrap() as usize;
    let payload_end = payload_location["end"].as_u64().unwrap() as usize;
    assert_eq!(
        &MESSAGE[payload_start..payload_end],
        b"c3ludGhldGljIGF0dGFjaG1lbnQ=\r\n"
    );
    assert_eq!(
        payload_resolution["text"],
        "c3ludGhldGljIGF0dGFjaG1lbnQ=\r\n"
    );

    let findings = json(
        send(
            &app,
            "POST",
            &format!("/api/v1/evidence/{id}/analyse"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert!(
        findings
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["title"] == "Reported SPF failure")
    );
    assert!(
        findings
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["title"] == "Reply-To domain mismatch")
    );
    let typed_analysis = json(
        send(
            &app,
            "POST",
            &format!("/api/v1/evidence/{id}/analysis"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(typed_analysis["contract_version"], 1);
    assert_eq!(
        typed_analysis["registered_rules"].as_array().unwrap().len(),
        13
    );
    assert_eq!(typed_analysis["registered_rules"][0]["rule_id"], "EF-0001");
    assert_eq!(typed_analysis["registered_rules"][1]["rule_id"], "EF-0002");
    assert_eq!(typed_analysis["registered_rules"][4]["rule_id"], "EF-0005");
    assert_eq!(typed_analysis["registered_rules"][5]["rule_id"], "EF-0006");
    assert_eq!(typed_analysis["registered_rules"][6]["rule_id"], "EF-0007");
    assert_eq!(typed_analysis["registered_rules"][7]["rule_id"], "EF-0008");
    assert_eq!(typed_analysis["registered_rules"][8]["rule_id"], "EF-0009");
    assert_eq!(typed_analysis["registered_rules"][8]["version"], 2);
    assert_eq!(typed_analysis["registered_rules"][9]["rule_id"], "EF-0010");
    assert_eq!(typed_analysis["registered_rules"][10]["rule_id"], "EF-0011");
    assert_eq!(typed_analysis["registered_rules"][11]["rule_id"], "EF-0012");
    assert_eq!(typed_analysis["registered_rules"][12]["rule_id"], "EF-0013");
    assert!(typed_analysis["identity_observations"].is_array());
    assert!(typed_analysis["authentication_observations"].is_array());
    assert!(typed_analysis["alignment_observations"].is_array());
    assert!(typed_analysis["routing_observations"].is_array());
    assert!(typed_analysis["routing_continuity"].is_array());
    assert!(typed_analysis["temporal_observations"].is_array());
    assert!(typed_analysis["reported_intervals"].is_array());
    assert!(typed_analysis["body_representations"].is_array());
    let body = &typed_analysis["body_representations"][0];
    assert!(body["representation_id"].is_string());
    assert!(body["transformations"].is_array());
    assert_eq!(
        body["coordinate_system"],
        "original_evidence_byte_offsets_end_exclusive"
    );
    assert!(body["transfer_mappings"].is_array());
    assert!(body["transfer_mapping_status"].is_string());
    assert!(typed_analysis["url_observations"].is_array());
    if let Some(url) = typed_analysis["url_observations"]
        .as_array()
        .and_then(|items| items.first())
    {
        assert!(url["representation_id"].is_string());
        assert!(url["decoded_range_utf8_bytes"]["start"].is_number());
        assert!(url["decoded_range_utf8_bytes"]["end"].is_number());
        assert!(url["source_reference_precision"].is_string());
        assert!(url["original_supporting_ranges"].is_array());
    }
    assert!(typed_analysis["domain_observations"].is_array());
    assert!(typed_analysis["content_observations"].is_array());
    assert!(typed_analysis["text_segments"].is_array());
    assert!(typed_analysis["contextual_observations"].is_array());
    if let Some(observation) = typed_analysis["contextual_observations"]
        .as_array()
        .and_then(|items| items.first())
    {
        assert!(observation["representation_id"].is_string());
        assert!(observation["source_reference_precision"].is_string());
        assert!(observation["original_supporting_ranges"].is_array());
    }
    assert!(typed_analysis["contextual_relationships"].is_array());
    assert!(typed_analysis["hyperlink_observations"].is_array());
    assert!(typed_analysis["form_observations"].is_array());
    assert!(typed_analysis["resource_observations"].is_array());
    assert!(typed_analysis["html_parse_status"].is_array());
    let from_identity = typed_analysis["identity_observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["role"] == "from")
        .unwrap();
    assert_eq!(
        from_identity["values"][0]["email_address"],
        "finance@example.test"
    );
    assert_eq!(
        from_identity["source_reference"]["context"]["header_name"],
        "From"
    );
    let reported_spf = typed_analysis["authentication_observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["mechanism"] == "spf")
        .unwrap();
    assert_eq!(reported_spf["reported_result"], "fail");
    assert_eq!(reported_spf["reporting_service"], "mx.example.test");
    assert_eq!(reported_spf["reported_not_independently_verified"], true);
    assert_eq!(
        typed_analysis["alignment_observations"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(typed_analysis["evaluations"].as_array().unwrap().len(), 13);
    assert_eq!(typed_analysis["findings"].as_array().unwrap().len(), 3);
    assert!(typed_analysis["findings"][0]["observation"].is_string());
    assert!(typed_analysis["findings"][0]["interpretation"].is_string());
    assert!(typed_analysis["findings"][0]["alternative_explanations"].is_array());
    assert!(typed_analysis["findings"][0]["recommendations"].is_array());
    assert!(typed_analysis["findings"][0]["source_references"].is_array());
    assert!(typed_analysis["structural_observations"].is_array());
    assert!(typed_analysis["parser_diagnostics"].is_array());
    let from = fields.iter().find(|h| h["name"] == "From").unwrap();
    let reference_id = from["reference"]["id"].as_str().unwrap();
    let resolved = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence-references/{reference_id}"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    let r = &resolved["reference"];
    let start = r["location"]["Exact"]["bytes"]["start"].as_u64().unwrap() as usize;
    let end = r["location"]["Exact"]["bytes"]["end"].as_u64().unwrap() as usize;
    assert!(start <= end && end <= MESSAGE.len());
    assert_eq!(
        resolved["text"].as_str().unwrap().as_bytes(),
        &MESSAGE[start..end]
    );

    let artefacts = json(
        send(
            &app,
            "GET",
            &format!("/api/v1/evidence/{id}/artefacts"),
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    for artefact in artefacts.as_array().unwrap() {
        let reference_id = artefact["id"].as_str().unwrap();
        let resolved = json(
            send(
                &app,
                "GET",
                &format!("/api/v1/evidence-references/{reference_id}"),
                Some(&token),
                Body::empty(),
                &[],
            )
            .await,
        )
        .await;
        let location = &resolved["reference"]["location"]["Exact"];
        let start = location["bytes"]["start"].as_u64().unwrap() as usize;
        let end = location["bytes"]["end"].as_u64().unwrap() as usize;
        assert!(start <= end && end <= MESSAGE.len());
        assert_eq!(
            resolved["text"].as_str().unwrap().as_bytes(),
            &MESSAGE[start..end]
        );
    }

    let list = json(
        send(
            &app,
            "GET",
            "/api/v1/evidence",
            Some(&token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let unknown = send(
        &app,
        "GET",
        "/api/v1/evidence/not-an-id",
        Some(&token),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    // A distinct session cannot resolve the first session's evidence identifier.
    let other_session = child_session(&app, &token).await;
    let cross_session = send(
        &app,
        "GET",
        &format!("/api/v1/evidence/{id}"),
        Some(&other_session),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(cross_session.status(), StatusCode::NOT_FOUND);
    assert_eq!(email_forensics::sha256_hex(MESSAGE), original_hash);
}

#[tokio::test]
async fn rejects_invalid_session_and_invalid_evidence_imports() {
    let app = app();
    let invalid = send(
        &app,
        "POST",
        "/api/v1/session",
        Some("wrong-launch-key"),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
    let token = session(&app).await;
    let unsupported = send(
        &app,
        "POST",
        "/api/v1/evidence",
        Some(&token),
        Body::from(MESSAGE),
        &[
            ("content-type", "text/plain".into()),
            ("x-evidence-name", STANDARD.encode("message.eml")),
        ],
    )
    .await;
    assert_eq!(unsupported.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let malformed = send(
        &app,
        "POST",
        "/api/v1/evidence",
        Some(&token),
        Body::from(b"not an email".as_slice()),
        &[
            ("content-type", "application/octet-stream".into()),
            ("x-evidence-name", STANDARD.encode("bad.eml")),
        ],
    )
    .await;
    assert_eq!(malformed.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn explicitly_rejects_registered_formats_without_a_parser() {
    let app = app();
    let token = session(&app).await;
    for name in [
        "mail.msg",
        "archive.pst",
        "archive.ost",
        "page.mht",
        "page.mhtml",
    ] {
        let response = send(
            &app,
            "POST",
            "/api/v1/evidence",
            Some(&token),
            Body::from(b"opaque bytes".to_vec()),
            &[
                ("content-type", "application/octet-stream".into()),
                ("x-evidence-name", STANDARD.encode(name.as_bytes())),
            ],
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{name}"
        );
        let body = json(response).await;
        assert!(body["error"].as_str().unwrap().contains("unsupported"));
    }
}

#[tokio::test]
async fn editor_registration_creates_a_preloaded_single_use_browser_launch() {
    const EDITOR_TOKEN: &str = "editor-integration-secret-with-256-bit-test-entropy";
    let app = application_with_editor(
        ADDRESS.parse().unwrap(),
        LAUNCH_KEY.into(),
        None,
        false,
        Some(EDITOR_TOKEN.into()),
    )
    .unwrap();
    let registered = json(
        send(
            &app,
            "POST",
            "/api/v1/editor/evidence",
            Some(EDITOR_TOKEN),
            Body::from(MESSAGE.to_vec()),
            &[
                ("content-type", "application/octet-stream".into()),
                ("x-evidence-name", STANDARD.encode("suspicious.eml")),
            ],
        )
        .await,
    )
    .await;
    let launch_url = registered["launch_url"].as_str().unwrap();
    let launch_key = launch_url.split("#access=").nth(1).unwrap();
    let evidence_id = registered["evidence"]["id"].as_str().unwrap();
    assert_eq!(registered["evidence"]["name"], "suspicious.eml");
    assert_eq!(registered["evidence"]["size"], MESSAGE.len());
    let credentials = json(
        send(
            &app,
            "POST",
            "/api/v1/session",
            Some(launch_key),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    let token = credentials["token"].as_str().unwrap();
    let listed = json(
        send(
            &app,
            "GET",
            "/api/v1/evidence",
            Some(token),
            Body::empty(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["id"], evidence_id);
    assert_eq!(
        send(
            &app,
            "POST",
            "/api/v1/session",
            Some(launch_key),
            Body::empty(),
            &[]
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &app,
            "POST",
            "/api/v1/editor/evidence",
            None,
            Body::from(MESSAGE.to_vec()),
            &[
                ("content-type", "application/octet-stream".into()),
                ("x-evidence-name", STANDARD.encode("unauthorised.eml")),
            ]
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn compiled_asset_router_serves_spa_routes_and_keeps_api_errors_distinct() {
    let root = std::env::temp_dir().join(format!("forensics-assets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("index.html"), b"<main>workspace</main>").unwrap();
    std::fs::write(root.join("app.js"), b"console.log('app')").unwrap();
    std::fs::write(root.join("app.css"), b"body{}").unwrap();
    let app = application(
        ADDRESS.parse().unwrap(),
        LAUNCH_KEY.into(),
        Some(&root),
        false,
    )
    .unwrap();
    let html = send(
        &app,
        "GET",
        "/investigations/example",
        None,
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(html.status(), StatusCode::OK);
    assert_eq!(html.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(
        to_bytes(html.into_body(), 128).await.unwrap().as_ref(),
        b"<main>workspace</main>"
    );
    let script = send(&app, "GET", "/app.js", None, Body::empty(), &[]).await;
    assert_eq!(script.headers()["content-type"], "text/javascript");
    let style = send(&app, "GET", "/app.css", None, Body::empty(), &[]).await;
    assert_eq!(style.headers()["content-type"], "text/css");
    let unknown_api = send(
        &app,
        "GET",
        "/api/v1/not-a-route",
        Some(LAUNCH_KEY),
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(unknown_api.status(), StatusCode::NOT_FOUND);
    assert_eq!(unknown_api.headers()["content-type"], "application/json");
    let unknown_asset = send(&app, "GET", "/missing.js", None, Body::empty(), &[]).await;
    assert_eq!(unknown_asset.status(), StatusCode::NOT_FOUND);
    assert_eq!(unknown_asset.headers()["content-type"], "application/json");
    std::fs::remove_dir_all(root).unwrap();
}
