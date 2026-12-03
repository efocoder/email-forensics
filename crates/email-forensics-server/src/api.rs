use super::*;
use axum::{
    Extension,
    body::{Body, to_bytes},
    extract::Path,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use email_forensics::{
    analysis::{AnalysisReport, ForensicFinding},
    evidence::{EvidenceReference, Location},
    investigation::Metadata,
};
use std::time::Duration;

fn validate_supported_name(name: &str) -> Result<()> {
    let lower = name.to_ascii_lowercase();
    if [".msg", ".pst", ".ost", ".mht", ".mhtml"]
        .iter()
        .any(|extension| lower.ends_with(extension))
    {
        return Err(Error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "This filename identifies an unsupported Outlook binary or MHTML container. The evidence was not parsed.",
        ));
    }
    Ok(())
}

#[derive(Serialize)]
pub(super) struct Health {
    status: &'static str,
}
#[derive(Serialize)]
pub(super) struct Version {
    product: &'static str,
    version: &'static str,
    api: u8,
}
#[derive(Serialize)]
pub(super) struct Credentials {
    token: String,
    expires_in_seconds: u64,
}
#[derive(Serialize)]
struct Resolution<'a> {
    reference: &'a EvidenceReference,
    text: Option<&'a str>,
}

pub(super) async fn health() -> Json<Health> {
    Json(Health { status: "ok" })
}
pub(super) async fn version() -> Json<Version> {
    Json(Version {
        product: "Email Forensics",
        version: env!("CARGO_PKG_VERSION"),
        api: 1,
    })
}
pub(super) async fn session(State(app): State<App>, h: HeaderMap) -> Result<Json<Credentials>> {
    if h.get_all("authorization").iter().count() != 1 {
        return Err(UNAUTHORISED);
    }
    let credential = bearer(&h).ok_or(UNAUTHORISED)?;
    let mut sessions = app.sessions()?;
    sessions.retain(|_, s| s.created.elapsed() < SESSION_LIFETIME);
    let launch_exchange = credential == app.launch_key;
    let mapped_session = if launch_exchange {
        None
    } else {
        let mut launches = app.launches.lock().map_err(|_| {
            Error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Launch store unavailable.",
            )
        })?;
        launches.retain(|_, launch| launch.created.elapsed() < Duration::from_secs(60));
        launches
            .remove(credential)
            .map(|launch| launch.session_token)
    };
    if launch_exchange {
        if app.launch_key_used.load(Ordering::Acquire) {
            return Err(UNAUTHORISED);
        }
    } else if mapped_session.is_none() && !sessions.contains_key(credential) {
        return Err(UNAUTHORISED);
    }
    if mapped_session.is_none() && sessions.len() >= 4 {
        return Err(FULL);
    }
    if launch_exchange {
        app.launch_key_used
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| UNAUTHORISED)?;
    }
    let token = if let Some(token) = mapped_session {
        token
    } else {
        let token = unique();
        sessions.insert(
            token.clone(),
            Session {
                case_id: unique(),
                created: Instant::now(),
                items: Default::default(),
            },
        );
        token
    };
    Ok(Json(Credentials {
        token,
        expires_in_seconds: SESSION_LIFETIME.as_secs(),
    }))
}

#[derive(Serialize)]
pub(super) struct EditorLaunch {
    evidence: Metadata,
    launch_url: String,
    expires_in_seconds: u64,
}

/// Registers only bytes explicitly supplied by the editor integration. The
/// capability is process-private and never exposed to the Angular browser.
pub(super) async fn editor_evidence(
    State(app): State<App>,
    h: HeaderMap,
    body: Body,
) -> Result<Json<EditorLaunch>> {
    if h.get("content-type")
        .is_none_or(|v| v != "application/octet-stream")
    {
        return Err(Error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Send original bytes as application/octet-stream.",
        ));
    }
    let name = h
        .get("x-evidence-name")
        .filter(|s| s.len() <= 512)
        .and_then(|s| STANDARD.decode(s).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| {
            !s.trim().is_empty()
                && s.len() <= 255
                && !s.contains(['\\', '/'])
                && !s.contains(char::is_control)
        })
        .ok_or(Error(
            StatusCode::BAD_REQUEST,
            "Invalid UTF-8 filename in X-Evidence-Name.",
        ))?;
    validate_supported_name(&name)?;
    let permit = app.imports.clone().try_acquire_owned().map_err(|_| FULL)?;
    let bytes = tokio::time::timeout(Duration::from_secs(15), to_bytes(body, MAX_BYTES))
        .await
        .map_err(|_| Error(StatusCode::REQUEST_TIMEOUT, "Import timed out."))?
        .map_err(|_| {
            Error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Cannot read upload within the 4 MiB limit.",
            )
        })?;
    if bytes.is_empty()
        || bytes.contains(&0)
        || bytes.iter().filter(|&&c| c == b'\n').take(16385).count() > 16384
    {
        return Err(Error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Expected text email with at most 16,384 newline characters.",
        ));
    }
    let id = unique();
    let case_id = unique();
    let analysis_case_id = case_id.clone();
    let source = bytes.to_vec();
    let item = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Investigation::examine(&analysis_case_id, &id, &name, source)
    })
    .await
    .map_err(|_| {
        Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Analysis worker unavailable.",
        )
    })?
    .map_err(|_| {
        Error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Cannot inspect this UTF-8 message or mailbox.",
        )
    })?;
    let evidence = item.metadata.clone();
    let session_token = unique();
    let mut sessions = app.sessions()?;
    sessions.retain(|_, s| s.created.elapsed() < super::SESSION_LIFETIME);
    if sessions.len() >= 4 {
        return Err(FULL);
    }
    let mut items = HashMap::new();
    items.insert(evidence.id.clone(), Arc::new(item));
    sessions.insert(
        session_token.clone(),
        super::Session {
            case_id,
            created: Instant::now(),
            items,
        },
    );
    drop(sessions);
    let launch_key = unique();
    app.launches
        .lock()
        .map_err(|_| {
            Error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Launch store unavailable.",
            )
        })?
        .insert(
            launch_key.clone(),
            super::LaunchSession {
                session_token,
                created: Instant::now(),
            },
        );
    let launch_origin = if app.dev {
        app.dev_origin.clone()
    } else {
        format!("http://{}", app.host)
    };
    Ok(Json(EditorLaunch {
        evidence,
        launch_url: format!("{launch_origin}/#access={launch_key}"),
        expires_in_seconds: 60,
    }))
}

pub(super) async fn import(
    State(app): State<App>,
    Extension(identity): Extension<Identity>,
    h: HeaderMap,
    body: Body,
) -> Result<Response> {
    if !h
        .get("content-type")
        .is_some_and(|v| v == "application/octet-stream")
    {
        return Err(Error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Send original bytes as application/octet-stream.",
        ));
    }
    let name = h
        .get("x-evidence-name")
        .filter(|s| s.len() <= 512)
        .and_then(|s| STANDARD.decode(s).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| {
            !s.trim().is_empty()
                && s.len() <= 255
                && !s.contains(['/', '\\'])
                && !s.contains(char::is_control)
        })
        .ok_or(Error(
            StatusCode::BAD_REQUEST,
            "Invalid UTF-8 filename in X-Evidence-Name.",
        ))?;
    validate_supported_name(&name)?;
    let permit = app.imports.clone().try_acquire_owned().map_err(|_| FULL)?;
    let bytes = tokio::time::timeout(Duration::from_secs(15), to_bytes(body, MAX_BYTES))
        .await
        .map_err(|_| Error(StatusCode::REQUEST_TIMEOUT, "Import timed out."))?
        .map_err(|_| {
            Error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Cannot read upload within the 4 MiB limit.",
            )
        })?;
    if bytes.is_empty()
        || bytes.contains(&0)
        || bytes.iter().filter(|&&c| c == b'\n').take(16385).count() > 16384
    {
        return Err(Error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Expected text email with at most 16,384 newline characters.",
        ));
    }
    let capacity = |s: &Session| {
        s.items.len() < 8
            && s.items.values().map(|i| i.metadata.size).sum::<usize>() + bytes.len()
                <= 8 * 1024 * 1024
    };
    let case_id = {
        let sessions = app.sessions()?;
        let s = sessions.get(&identity.0).ok_or(UNAUTHORISED)?;
        if !capacity(s) {
            return Err(FULL);
        }
        s.case_id.clone()
    };
    let id = unique();
    let source = bytes.to_vec();
    let item = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Investigation::examine(&case_id, &id, &name, source)
    })
    .await
    .map_err(|_| {
        Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Analysis worker unavailable.",
        )
    })?
    .map_err(|_| {
        Error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Cannot inspect this UTF-8 message or mailbox.",
        )
    })?;
    let mut sessions = app.sessions()?;
    let s = sessions.get_mut(&identity.0).ok_or(UNAUTHORISED)?;
    if !capacity(s) {
        return Err(FULL);
    }
    let res = (StatusCode::CREATED, Json(&item.metadata)).into_response();
    s.items.insert(item.metadata.id.clone(), Arc::new(item));
    Ok(res)
}
pub(super) async fn list(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
) -> Result<Response> {
    let sessions = app.sessions()?;
    let s = sessions.get(&i.0).ok_or(UNAUTHORISED)?;
    Ok(Json(s.items.values().map(|e| &e.metadata).collect::<Vec<_>>()).into_response())
}
pub(super) async fn metadata(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path(id): Path<String>,
) -> Result<Response> {
    Ok(Json(&app.evidence(&i, &id)?.metadata).into_response())
}
pub(super) async fn source(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path(id): Path<String>,
) -> Result<Response> {
    Ok((
        [
            ("content-type", "application/octet-stream"),
            ("content-disposition", "attachment; filename=\"source.eml\""),
        ],
        app.evidence(&i, &id)?.original.clone(),
    )
        .into_response())
}
pub(super) async fn structured(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path(id): Path<String>,
) -> Result<Response> {
    Ok(Json(&app.evidence(&i, &id)?.structured).into_response())
}
pub(super) async fn mime_boundaries(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path(id): Path<String>,
) -> Result<Response> {
    Ok(Json(&app.evidence(&i, &id)?.delimiters).into_response())
}
pub(super) async fn view(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path((id, view)): Path<(String, String)>,
) -> Result<Response> {
    let item = app.evidence(&i, &id)?;
    use email_forensics::investigation::HeaderField;
    let headers = |predicate: fn(&HeaderField) -> bool| {
        Json(
            item.headers
                .iter()
                .filter(|h| predicate(h))
                .collect::<Vec<_>>(),
        )
        .into_response()
    };
    Ok(match view.as_str() {
        "headers" => Json(&item.headers).into_response(),
        "relevant-headers" => headers(HeaderField::relevant),
        "authentication" => headers(HeaderField::authentication),
        "routing" => Json(item.routing()).into_response(),
        "mime" => Json(&item.parts).into_response(),
        "attachments" => Json(&item.attachments).into_response(),
        "artefacts" => Json(item.references.values().collect::<Vec<_>>()).into_response(),
        _ => return Err(MISSING),
    })
}
pub(super) async fn attachment(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path((id, aid)): Path<(String, String)>,
) -> Result<Response> {
    let item = app.evidence(&i, &id)?;
    Ok(Json(
        item.attachments
            .iter()
            .find(|a| a.reference.context.attachment_id.as_ref() == Some(&aid))
            .ok_or(MISSING)?,
    )
    .into_response())
}
pub(super) async fn extract(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path((id, aid)): Path<(String, String)>,
) -> Result<Response> {
    let item = app.evidence(&i, &id)?;
    let a = item
        .attachments
        .iter()
        .find(|a| a.reference.context.attachment_id.as_ref() == Some(&aid))
        .ok_or(MISSING)?;
    Ok((
        [
            ("content-type", "application/octet-stream"),
            (
                "content-disposition",
                "attachment; filename=\"extracted.bin\"",
            ),
            ("x-content-sha256", a.info.sha256.as_str()),
        ],
        a.info.decoded.clone(),
    )
        .into_response())
}
pub(super) async fn analyse(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path(id): Path<String>,
) -> Result<Response> {
    let item = app.evidence(&i, &id)?;
    let permit = app.imports.try_acquire_owned().map_err(|_| FULL)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let report = item.analyse();
        let mut legacy = Vec::new();
        for observation in report.structural_observations {
            legacy.push(LegacyFinding {
                title: observation.code,
                detail: observation.message,
                category: "Structure".into(),
                refs: vec![observation.source_reference],
            });
        }
        for diagnostic in report.parser_diagnostics {
            legacy.push(LegacyFinding {
                title: diagnostic.code,
                detail: diagnostic.message,
                category: "Structure".into(),
                refs: vec![diagnostic.source_reference],
            });
        }
        legacy.extend(report.findings.into_iter().map(legacy_analytic_finding));
        Json(legacy).into_response()
    })
    .await
    .map_err(|_| {
        Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Analysis worker unavailable.",
        )
    })
}

#[derive(Serialize)]
struct LegacyFinding {
    title: String,
    detail: String,
    category: String,
    refs: Vec<EvidenceReference>,
}

fn legacy_analytic_finding(finding: ForensicFinding) -> LegacyFinding {
    let category = match finding.category {
        email_forensics::analysis::RuleCategory::Authentication => "Authentication",
        email_forensics::analysis::RuleCategory::Identity => "Sender Identity",
        email_forensics::analysis::RuleCategory::Routing => "Mail Routing",
        email_forensics::analysis::RuleCategory::Temporal => "Temporal Analysis",
        email_forensics::analysis::RuleCategory::Url => "URL Examination",
        email_forensics::analysis::RuleCategory::Content => "Content Analysis",
    };
    LegacyFinding {
        title: finding.title,
        detail: finding.observation,
        category: category.into(),
        refs: finding.source_references,
    }
}

pub(super) async fn analysis(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path(id): Path<String>,
) -> Result<Response> {
    let item = app.evidence(&i, &id)?;
    let permit = app.imports.try_acquire_owned().map_err(|_| FULL)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let result: AnalysisReport = item.analyse();
        Json(result).into_response()
    })
    .await
    .map_err(|_| {
        Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Analysis worker unavailable.",
        )
    })
}
pub(super) async fn resolve(
    State(app): State<App>,
    Extension(i): Extension<Identity>,
    Path(id): Path<String>,
) -> Result<Response> {
    let item = {
        let sessions = app.sessions()?;
        sessions
            .get(&i.0)
            .ok_or(UNAUTHORISED)?
            .items
            .values()
            .find(|e| e.references.contains_key(&id))
            .cloned()
            .ok_or(MISSING)?
    };
    let reference = &item.references[&id];
    let text = match &reference.location {
        Location::Exact { bytes, .. } => item
            .original
            .get(bytes.clone())
            .and_then(|b| std::str::from_utf8(b).ok()),
        Location::Logical { .. } => None,
    };
    Ok(Json(Resolution { reference, text }).into_response())
}
