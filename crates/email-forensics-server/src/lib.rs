//! Loopback HTTP adapter. Forensic interpretation lives in email-forensics-core.
mod api;
mod assets;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use email_forensics::investigation::Investigation;
use serde::Serialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use uuid::Uuid;

pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const SESSION_LIFETIME: Duration = Duration::from_secs(4 * 3600);
type Sessions = HashMap<String, Session>;
struct LaunchSession {
    session_token: String,
    created: Instant,
}
struct Session {
    case_id: String,
    created: Instant,
    items: HashMap<String, Arc<Investigation>>,
}
#[derive(Clone)]
struct App {
    host: String,
    dev: bool,
    dev_origin: String,
    launch_key: String,
    launch_key_used: Arc<AtomicBool>,
    editor_token: Option<String>,
    launches: Arc<Mutex<HashMap<String, LaunchSession>>>,
    sessions: Arc<Mutex<Sessions>>,
    imports: Arc<Semaphore>,
    assets: Arc<assets::Assets>,
}
#[derive(Clone)]
struct Identity(String);
#[derive(Debug)]
struct Error(StatusCode, &'static str);
#[derive(Serialize)]
struct Problem {
    error: &'static str,
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(Problem { error: self.1 })).into_response()
    }
}
type Result<T> = std::result::Result<T, Error>;
const UNAUTHORISED: Error = Error(
    StatusCode::UNAUTHORIZED,
    "Open the private launch link to establish a local session.",
);
const MISSING: Error = Error(StatusCode::NOT_FOUND, "Object not found in this session.");
const FULL: Error = Error(
    StatusCode::TOO_MANY_REQUESTS,
    "Local investigation capacity reached.",
);
fn unique() -> String {
    Uuid::new_v4().simple().to_string()
}
fn is_loopback_http_origin(origin: &str) -> bool {
    origin
        .strip_prefix("http://")
        .and_then(|authority| authority.parse::<SocketAddr>().ok())
        .is_some_and(|address| address.ip().is_loopback() && address.port() != 0)
}
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

impl App {
    fn sessions(&self) -> Result<std::sync::MutexGuard<'_, Sessions>> {
        self.sessions.lock().map_err(|_| {
            Error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Session store unavailable.",
            )
        })
    }
    fn evidence(&self, identity: &Identity, id: &str) -> Result<Arc<Investigation>> {
        self.sessions()?
            .get(&identity.0)
            .ok_or(UNAUTHORISED)?
            .items
            .get(id)
            .cloned()
            .ok_or(MISSING)
    }
}

pub fn application(
    address: SocketAddr,
    launch_key: String,
    assets: Option<&Path>,
    dev: bool,
) -> std::io::Result<Router> {
    application_with_editor(address, launch_key, assets, dev, None)
}

pub fn application_with_editor(
    address: SocketAddr,
    launch_key: String,
    assets: Option<&Path>,
    dev: bool,
    editor_token: Option<String>,
) -> std::io::Result<Router> {
    if !address.ip().is_loopback() || launch_key.len() < 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "A loopback address and private launch key are required",
        ));
    }
    let dev_origin = std::env::var("EMAIL_FORENSICS_DEV_ORIGIN")
        .unwrap_or_else(|_| "http://127.0.0.1:4200".into());
    if dev && !is_loopback_http_origin(&dev_origin) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Development UI origin must be an explicit HTTP loopback origin",
        ));
    }
    let state = App {
        host: address.to_string(),
        dev,
        dev_origin,
        launch_key,
        launch_key_used: Arc::new(AtomicBool::new(false)),
        editor_token: editor_token.filter(|token| token.len() >= 32),
        launches: Default::default(),
        sessions: Default::default(),
        imports: Arc::new(Semaphore::new(2)),
        assets: Arc::new(assets::Assets::load(assets)?),
    };
    let investigation = Router::new()
        .route("/health", get(api::health))
        .route("/version", get(api::version))
        .route("/evidence", post(api::import).get(api::list))
        .route("/evidence/{id}", get(api::metadata))
        .route("/evidence/{id}/source", get(api::source))
        .route("/evidence/{id}/headers/structured", get(api::structured))
        .route("/evidence/{id}/mime/boundaries", get(api::mime_boundaries))
        .route(
            "/evidence/{id}/attachments/{attachment}",
            get(api::attachment),
        )
        .route(
            "/evidence/{id}/attachments/{attachment}/extract",
            post(api::extract),
        )
        .route("/evidence/{id}/analysis", post(api::analysis))
        .route("/evidence/{id}/analyse", post(api::analyse))
        .route("/evidence/{id}/{view}", get(api::view))
        .route("/evidence-references/{id}", get(api::resolve))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorise))
        .route("/session", post(api::session))
        .fallback(|| async { MISSING });
    let editor = Router::new()
        .route("/editor/evidence", post(api::editor_evidence))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            editor_authorise,
        ));
    Ok(Router::new()
        .nest("/api/v1", investigation.merge(editor))
        .fallback(get(assets::serve))
        .layer(middleware::from_fn_with_state(state.clone(), boundary))
        .with_state(state))
}

async fn editor_authorise(State(app): State<App>, req: Request, next: Next) -> Result<Response> {
    if req.headers().get_all("authorization").iter().count() != 1 {
        return Err(UNAUTHORISED);
    }
    let supplied = bearer(req.headers()).ok_or(UNAUTHORISED)?;
    let Some(expected) = app.editor_token.as_deref() else {
        return Err(UNAUTHORISED);
    };
    if supplied.len() != expected.len()
        || !supplied
            .as_bytes()
            .iter()
            .zip(expected.as_bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            .eq(&0)
    {
        return Err(UNAUTHORISED);
    }
    Ok(next.run(req).await)
}

/// Bind the service listener exclusively to IPv4 loopback. Port zero asks the
/// OS for an available local port; there is no wildcard-interface fallback.
pub async fn bind_loopback(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await
}

async fn authorise(State(app): State<App>, mut req: Request, next: Next) -> Result<Response> {
    let token = bearer(req.headers()).ok_or(UNAUTHORISED)?.to_owned();
    {
        let mut sessions = app.sessions()?;
        sessions.retain(|_, s| s.created.elapsed() < SESSION_LIFETIME);
        if !sessions.contains_key(&token) {
            return Err(UNAUTHORISED);
        }
    }
    req.extensions_mut().insert(Identity(token));
    Ok(next.run(req).await)
}
async fn boundary(State(app): State<App>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let host_ok = h.get_all("host").iter().count() == 1
        && h.get("host").is_some_and(|v| v == app.host.as_str());
    let origin_ok = h.get_all("origin").iter().count() <= 1
        && h.get("origin").is_none_or(|v| {
            v == format!("http://{}", app.host).as_str() || app.dev && v == app.dev_origin.as_str()
        });
    let foreign = h.get("sec-fetch-site").is_some_and(|v| v == "cross-site");
    let api = req.uri().path().starts_with("/api/");
    let dev_origin = app.dev
        && h.get("origin")
            .is_some_and(|v| v == app.dev_origin.as_str());
    let preflight = *req.method() == Method::OPTIONS;
    let preflight_ok = preflight
        && api
        && dev_origin
        && h.get("access-control-request-method")
            .is_some_and(|v| v == "GET" || v == "POST")
        && h.get("access-control-request-headers").is_some_and(|v| {
            v.to_str().is_ok_and(|headers| {
                headers.split(',').all(|header| {
                    matches!(
                        header.trim().to_ascii_lowercase().as_str(),
                        "authorization" | "content-type" | "x-evidence-name"
                    )
                })
            })
        });
    let mut res = if !host_ok || !origin_ok || (api && foreign) {
        Error(StatusCode::FORBIDDEN, "Local host and origin required.").into_response()
    } else if preflight && preflight_ok {
        StatusCode::NO_CONTENT.into_response()
    } else if preflight {
        Error(
            StatusCode::FORBIDDEN,
            "Cross-origin request is not allowed.",
        )
        .into_response()
    } else if *req.method() != Method::GET
        && *req.method() != Method::HEAD
        && *req.method() != Method::POST
    {
        Error(StatusCode::METHOD_NOT_ALLOWED, "Unsupported method.").into_response()
    } else {
        next.run(req).await
    };
    if api
        && res.status().is_client_error()
        && !res
            .headers()
            .get("content-type")
            .is_some_and(|v| v == "application/json")
    {
        res = Error(res.status(), "Invalid API request.").into_response();
    }
    let h = res.headers_mut();
    if api && dev_origin {
        if let Ok(value) = HeaderValue::from_str(&app.dev_origin) {
            h.insert("access-control-allow-origin", value);
        }
        h.insert("vary", HeaderValue::from_static("Origin"));
        if preflight {
            h.insert(
                "access-control-allow-methods",
                HeaderValue::from_static("GET, POST"),
            );
            h.insert(
                "access-control-allow-headers",
                HeaderValue::from_static("authorization, content-type, x-evidence-name"),
            );
            h.insert("access-control-max-age", HeaderValue::from_static("0"));
        }
    }
    for (k, v) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'",
        ),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    res
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get};
    use std::time::Instant;
    use tower::ServiceExt;

    #[test]
    fn development_origin_accepts_only_explicit_loopback_http_authorities() {
        assert!(is_loopback_http_origin("http://127.0.0.1:4200"));
        assert!(is_loopback_http_origin("http://[::1]:4200"));
        for origin in [
            "https://127.0.0.1:4200",
            "http://localhost:4200",
            "http://192.0.2.1:4200",
            "http://127.0.0.1:0",
            "http://127.0.0.1:4200/path",
            "http://user@127.0.0.1:4200",
        ] {
            assert!(!is_loopback_http_origin(origin), "accepted {origin}");
        }
    }

    #[tokio::test]
    async fn expired_bearer_session_is_removed_and_rejected() {
        let token = "expired-test-session".to_owned();
        let state = App {
            host: "127.0.0.1:4317".into(),
            dev: false,
            dev_origin: "http://127.0.0.1:4200".into(),
            launch_key: "test-only-launch-key-with-sufficient-entropy".into(),
            launch_key_used: Arc::new(AtomicBool::new(true)),
            editor_token: None,
            launches: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::from([(
                token.clone(),
                Session {
                    case_id: unique(),
                    created: Instant::now() - SESSION_LIFETIME - Duration::from_secs(1),
                    items: HashMap::new(),
                },
            )]))),
            imports: Arc::new(Semaphore::new(2)),
            assets: Arc::new(assets::Assets::default()),
        };
        let router = Router::new()
            .route("/private", get(|| async { StatusCode::OK }))
            .route_layer(middleware::from_fn_with_state(state.clone(), authorise))
            .with_state(state.clone());
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/private")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!state.sessions.lock().unwrap().contains_key(&token));
    }
}
