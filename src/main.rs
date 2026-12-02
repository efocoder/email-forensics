use email_forensics::{format_email, format_header_value, header_explanation};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io::{self, BufRead, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};
use uuid::Uuid;

const MAX_FRAME: usize = 16 * 1024 * 1024;
#[derive(Clone)]
struct Doc {
    version: i64,
    text: String,
}
struct Server {
    docs: HashMap<String, Doc>,
    roots: Vec<PathBuf>,
    client_supports_show_document: bool,
    next_client_request_id: u64,
    pending_client_requests: HashSet<String>,
    shutdown: bool,
    runtime: RefCell<Option<RuntimeProcess>>,
}

struct RuntimeProcess {
    child: Child,
    host: String,
    editor_token: String,
}
impl Drop for RuntimeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn write_attachment_derivative(
    parent: &Path,
    source_hash: &str,
    filename: &str,
    attachment: &[u8],
    manifest: &[u8],
) -> io::Result<PathBuf> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
        path::Component,
    };

    // Walk from root without following symlinks, then retain the directory
    // handle. All output creation below remains relative to this pinned handle.
    let parent_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if parent_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut parent_handle = unsafe { std::fs::File::from_raw_fd(parent_fd) };
    for component in parent.components() {
        let Component::Normal(part) = component else {
            if matches!(component, Component::RootDir | Component::CurDir) {
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Output parent must be an absolute canonical directory",
            ));
        };
        let part = CString::new(part.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid parent component"))?;
        let fd = unsafe {
            libc::openat(
                parent_handle.as_raw_fd(),
                part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        parent_handle = unsafe { std::fs::File::from_raw_fd(fd) };
    }

    let (name, dir) = (0..1000)
        .find_map(|i| {
            let name = if i == 0 {
                format!("email-attachments-{}", &source_hash[..12])
            } else {
                format!("email-attachments-{}-{i}", &source_hash[..12])
            };
            let c_name = CString::new(name.as_bytes()).ok()?;
            // mkdirat is exclusive; EEXIST (including a symlink) moves to a new name.
            let result =
                unsafe { libc::mkdirat(parent_handle.as_raw_fd(), c_name.as_ptr(), 0o700) };
            (result == 0).then_some((name, c_name))
        })
        .ok_or_else(|| io::Error::other("Could not create a unique extraction directory"))?;

    let dir_fd = unsafe {
        libc::openat(
            parent_handle.as_raw_fd(),
            dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir_handle = unsafe { std::fs::File::from_raw_fd(dir_fd) };
    let write_new = |name: &str, bytes: &[u8]| -> io::Result<()> {
        let c_name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid output name"))?;
        let fd = unsafe {
            libc::openat(
                dir_handle.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.write_all(bytes)
    };
    if let Err(error) =
        write_new(filename, attachment).and_then(|()| write_new("provenance.json", manifest))
    {
        let payload = CString::new(filename).expect("sanitised attachment filename has no NUL");
        unsafe {
            libc::unlinkat(dir_handle.as_raw_fd(), payload.as_ptr(), 0);
            libc::unlinkat(dir_handle.as_raw_fd(), c"provenance.json".as_ptr(), 0);
            libc::unlinkat(parent_handle.as_raw_fd(), dir.as_ptr(), libc::AT_REMOVEDIR);
        }
        return Err(error);
    }
    Ok(parent.join(name))
}

#[cfg(not(unix))]
fn write_attachment_derivative(
    _parent: &Path,
    _source_hash: &str,
    _filename: &str,
    _attachment: &[u8],
    _manifest: &[u8],
) -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Race-resistant filesystem extraction is unavailable on this platform; use the browser-mediated download",
    ))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("email-forensics-lsp: {e}");
        std::process::exit(1);
    }
}
fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut server = Server {
        docs: HashMap::new(),
        roots: Vec::new(),
        client_supports_show_document: false,
        next_client_request_id: 1,
        pending_client_requests: HashSet::new(),
        shutdown: false,
        runtime: RefCell::new(None),
    };
    while let Some(message) = read_message(&mut input)? {
        let id = message.get("id").cloned();
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        if method.is_empty() {
            if let Some(request_id) = id.as_ref().and_then(Value::as_str) {
                if server.pending_client_requests.remove(request_id)
                    && (message.get("error").is_some()
                        || message.pointer("/result/success") == Some(&Value::Bool(false)))
                {
                    let detail = message
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .unwrap_or("Zed did not open the generated document");
                    write_message(
                        &mut output,
                        &json!({"jsonrpc":"2.0","method":"window/showMessage","params":{"type":1,"message":detail}}),
                    )?;
                }
            }
            continue;
        }
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let mut show_document_uri = None;
        let result = match method {
            "initialize" => {
                server.roots = workspace_roots(&params);
                server.client_supports_show_document = params
                    .pointer("/capabilities/window/showDocument/support")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Some(json!({"capabilities": {
                "textDocumentSync": 1, "hoverProvider": true,
                "codeActionProvider": {"codeActionKinds": ["refactor.rewrite", "quickfix"]},
                "executeCommandProvider": {"commands": ["emailForensics.openForensicsWorkspace", "emailForensics.openFormattedEmail", "emailForensics.openRawSource", "emailForensics.extractAttachment"]}
            }, "serverInfo": {"name":"Email Forensics", "version":"0.1.0"}}))
            }
            "initialized" | "$/setTrace" | "$/cancelRequest" => None,
            "shutdown" => {
                server.shutdown = true;
                Some(Value::Null)
            }
            "exit" => break,
            "textDocument/didOpen" => {
                if let Some(td) = params.get("textDocument") {
                    let uri = strv(td, "uri");
                    server.docs.insert(
                        uri.clone(),
                        Doc {
                            version: num(td, "version"),
                            text: strv(td, "text"),
                        },
                    );
                    write_message(&mut output, &server.diagnostics(&uri))?;
                }
                None
            }
            "textDocument/didChange" => {
                if let Some(td) = params.get("textDocument")
                    && let Some(change) = params
                        .get("contentChanges")
                        .and_then(Value::as_array)
                        .and_then(|a| a.last())
                {
                    let uri = strv(td, "uri");
                    server.docs.insert(
                        uri.clone(),
                        Doc {
                            version: num(td, "version"),
                            text: strv(change, "text"),
                        },
                    );
                    write_message(&mut output, &server.diagnostics(&uri))?;
                }
                None
            }
            "textDocument/didClose" => {
                if let Some(td) = params.get("textDocument") {
                    let uri = strv(td, "uri");
                    server.docs.remove(&uri);
                    write_message(
                        &mut output,
                        &json!({"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{"uri":uri,"diagnostics":[]}}),
                    )?;
                }
                None
            }
            "textDocument/hover" => Some(server.hover(&params)),
            "textDocument/codeAction" => Some(server.code_actions(&params)),
            "workspace/executeCommand" => {
                let mut command_result = server.execute_command(&params);
                if let Some(error) = command_result.get("error").and_then(Value::as_str) {
                    write_message(
                        &mut output,
                        &json!({"jsonrpc":"2.0","method":"window/showMessage","params":{"type":1,"message":error}}),
                    )?;
                    command_result = Value::Null;
                }
                if let Some(uri) = command_result
                    .as_object_mut()
                    .and_then(|object| object.remove("__show_document_uri"))
                    .and_then(|uri| uri.as_str().map(str::to_owned))
                {
                    show_document_uri = Some(uri);
                }
                Some(command_result)
            }
            _ => {
                if id.is_some() {
                    Some(Value::Null)
                } else {
                    None
                }
            }
        };
        if let (Some(id), Some(result)) = (id, result) {
            write_message(
                &mut output,
                &json!({"jsonrpc":"2.0","id":id,"result":result}),
            )?;
        }
        if let Some(uri) = show_document_uri {
            let request_id = format!("email-forensics-show-{}", server.next_client_request_id);
            server.next_client_request_id += 1;
            server.pending_client_requests.insert(request_id.clone());
            write_message(
                &mut output,
                &json!({"jsonrpc":"2.0","id":request_id,"method":"window/showDocument","params":{"uri":uri,"external":uri.starts_with("http://127.0.0.1:"),"takeFocus":true}}),
            )?;
        }
        if server.shutdown && method == "exit" {
            break;
        }
    }
    Ok(())
}

fn runtime_executable() -> io::Result<PathBuf> {
    let name = if cfg!(windows) {
        "email-forensics-server.exe"
    } else {
        "email-forensics-server"
    };
    if let Some(dir) = std::env::var_os("EMAIL_FORENSICS_RUNTIME_DIR") {
        let path = PathBuf::from(dir);
        let candidate = if path.is_dir() { path.join(name) } else { path };
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "EMAIL_FORENSICS_RUNTIME_DIR does not contain the packaged service executable",
        ));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "No packaged email-forensics-server was found. Set EMAIL_FORENSICS_RUNTIME_DIR to the package directory.",
    ))
}

fn start_runtime() -> io::Result<RuntimeProcess> {
    let executable = runtime_executable()?;
    let ui = std::env::var_os("EMAIL_FORENSICS_UI")
        .map(PathBuf::from)
        .unwrap_or_else(|| executable.with_file_name("ui"));
    if !ui.join("index.html").is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "The packaged UI assets are missing (expected sibling ui/index.html)",
        ));
    }
    let editor_token = Uuid::new_v4().simple().to_string();
    let mut child = Command::new(&executable)
        .env("EMAIL_FORENSICS_PORT", "0")
        .env("EMAIL_FORENSICS_EDITOR_TOKEN", &editor_token)
        .env("EMAIL_FORENSICS_UI", &ui)
        .env_remove("EMAIL_FORENSICS_DEV")
        .env_remove("EMAIL_FORENSICS_DEV_ORIGIN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("service stdout was unavailable"))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        let result = reader.read_line(&mut line).map(|_| line);
        let _ = tx.send(result);
    });
    let line = match rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(line)) => line,
        Ok(Err(error)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "service did not become ready within 15 seconds",
            ));
        }
    };
    let address = line
        .trim()
        .strip_prefix("Private investigation link: http://")
        .and_then(|value| value.split('/').next())
        .ok_or_else(|| io::Error::other("service readiness output was invalid"))?;
    let (ip, port) = address
        .rsplit_once(':')
        .ok_or_else(|| io::Error::other("service readiness address was invalid"))?;
    if ip != "127.0.0.1" || port.parse::<u16>().is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "service did not bind the expected IPv4 loopback address",
        ));
    }
    Ok(RuntimeProcess {
        child,
        host: address.to_owned(),
        editor_token,
    })
}

fn editor_register(host: &str, token: &str, name: &str, bytes: &[u8]) -> Result<Value, String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let port = host
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .ok_or("Invalid local port")?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .map_err(|_| "Local service is not reachable")?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "Could not configure service timeout")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "Could not configure service timeout")?;
    let encoded_name = STANDARD.encode(name.as_bytes());
    write!(stream,"POST /api/v1/editor/evidence HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/octet-stream\r\nX-Evidence-Name: {encoded_name}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len()).and_then(|_|stream.write_all(bytes)).map_err(|_|"Could not send selected email to the local service")?;
    let mut response = Vec::new();
    stream
        .take(64 * 1024)
        .read_to_end(&mut response)
        .map_err(|_| "Could not read the local service response")?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("Invalid local service response")?;
    let headers = std::str::from_utf8(&response[..split])
        .map_err(|_| "Invalid local service response headers")?;
    if !headers
        .lines()
        .next()
        .is_some_and(|line| line.contains(" 200 "))
    {
        return Err(
            "The local service rejected the selected email. Check its format and size.".into(),
        );
    }
    serde_json::from_slice(&response[split + 4..])
        .map_err(|_| "Invalid local service response body".into())
}

impl Server {
    fn diagnostics(&self, uri: &str) -> Value {
        let diagnostics = self
            .docs
            .get(uri)
            .and_then(|doc| format_email(doc.text.as_bytes()).ok())
            .map(|report| {
                report.observations.into_iter().map(|item| {
                json!({
                    "range": {"start": offset_position(&self.docs[uri].text, item.source_start),
                              "end": offset_position(&self.docs[uri].text, item.source_end)},
                    "severity": 2,
                    "code": item.code,
                    "source": "Email Forensics",
                    "message": item.message
                })
            }).collect::<Vec<_>>()
            })
            .unwrap_or_default();
        json!({"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{"uri":uri,"diagnostics":diagnostics}})
    }

    fn hover(&self, params: &Value) -> Value {
        let (uri, doc) = match self.document(params) {
            Some(v) => v,
            None => return Value::Null,
        };
        let pos = params.get("position").cloned().unwrap_or(Value::Null);
        let offset = lsp_offset(
            &doc.text,
            num(&pos, "line") as usize,
            num(&pos, "character") as usize,
        );
        let (name, value) = match header_at(&doc.text, offset) {
            Some(v) => v,
            None => return Value::Null,
        };
        let body = match format_header_value(&name, value.as_bytes()) {
            Some(v) => v,
            None => {
                let Ok(parsed) = format_email(doc.text.as_bytes()) else {
                    return Value::Null;
                };
                let Some(observation) = parsed
                    .observations
                    .iter()
                    .find(|o| o.source_start <= offset && offset <= o.source_end)
                else {
                    return Value::Null;
                };
                return json!({"contents":{"kind":"markdown","value":format!("**{}** — retained verbatim\n\n{}", name, observation.message)}});
            }
        };
        let contents = format!("{}\n\n{}\n\n{}", name, body, header_explanation(&name));
        let _ = uri;
        json!({"contents":{"kind":"markdown","value":format!("```text\n{}\n```", contents)}})
    }

    fn code_actions(&self, params: &Value) -> Value {
        let (uri, doc) = match self.document(params) {
            Some(v) => v,
            None => return json!([]),
        };
        if !self.in_workspace(&uri) {
            return json!([]);
        }
        let Some(path) = file_path(&uri) else {
            return json!([]);
        };
        let Ok(path) = path.canonicalize() else {
            return json!([]);
        };
        let is_email = matches!(
            path.extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("eml" | "emlx" | "mbox")
        );
        let mut actions = if is_email && self.client_supports_show_document {
            vec![json!({
                "title":"Open Email Forensics Workspace","kind":"refactor.rewrite",
                "command":{"title":"Open Email Forensics Workspace","command":"emailForensics.openForensicsWorkspace",
                "arguments":[{"uri":uri,"version":doc.version}]}
            })]
        } else {
            Vec::new()
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return Value::Array(actions);
        };
        let Ok(disk_text) = String::from_utf8(bytes.clone()) else {
            return Value::Array(actions);
        };
        if normalise_eol(&disk_text) != normalise_eol(&doc.text) {
            return Value::Array(actions);
        }
        let derivative_sidecar = PathBuf::from(format!("{}.provenance.json", path.display()));
        if self.client_supports_show_document
            && derivative_sidecar.is_file()
            && let Ok(meta) = std::fs::read(&derivative_sidecar)
                .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(io::Error::other))
            && strv(&meta, "representation").starts_with("derivative examination copy")
        {
            return json!([{"title":"Open Raw Source","kind":"refactor.rewrite","command":{"title":"Open Raw Source","command":"emailForensics.openRawSource","arguments":[{"uri":uri,"version":doc.version}]}}]);
        }
        let Ok(formatted) = format_email(&bytes) else {
            return json!([]);
        };
        let range = params.get("range").cloned().unwrap_or(Value::Null);
        let start = position_offset(&doc.text, range.get("start").unwrap_or(&Value::Null));
        let end = position_offset(&doc.text, range.get("end").unwrap_or(&Value::Null));

        // This action opens a view of the whole message. Only extraction is
        // scoped to the selected part. Comparing bytes also handles folds
        // whose presentation is shorter than the original.
        if self.client_supports_show_document && formatted.output != bytes {
            actions.push(json!({"title":"Open Formatted Email","kind":"refactor.rewrite",
                "command":{"title":"Open Formatted Email","command":"emailForensics.openFormattedEmail",
                "arguments":[{"uri":uri,"version":doc.version,"sha256":formatted.source_sha256}]}}));
        }
        for attachment in &formatted.attachments {
            if attachment.source_start <= end && attachment.source_end >= start {
                actions.push(json!({"title":format!("Extract attachment safely: {}", attachment.filename),"kind":"quickfix",
                    "command":{"title":"Extract attachment safely","command":"emailForensics.extractAttachment",
                    "arguments":[{"uri":uri,"version":doc.version,"index":attachment.index,"sha256":formatted.source_sha256}]}}));
            }
        }
        Value::Array(actions)
    }

    fn execute_command(&self, params: &Value) -> Value {
        let command = strv(params, "command");
        if command == "emailForensics.openForensicsWorkspace" {
            return self.open_forensics_workspace(params);
        }
        if command == "emailForensics.openFormattedEmail" {
            return self.open_formatted(params);
        }
        if command == "emailForensics.openRawSource" {
            return self.open_raw(params);
        }
        if command != "emailForensics.extractAttachment" {
            return json!({"error":"Unsupported command"});
        }
        let Some(arg) = params
            .get("arguments")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        else {
            return json!({"error":"Missing attachment action arguments"});
        };
        let uri = strv(arg, "uri");
        let Some(doc) = self.docs.get(&uri) else {
            return json!({"error":"Source document is no longer open"});
        };
        if doc.version != num(arg, "version") {
            return json!({"error":"Source document changed; rerun the action on the current version"});
        }
        if !self.in_workspace(&uri) {
            return json!({"error":"Source is outside the active workspace"});
        }
        let Some(path) = file_path(&uri) else {
            return json!({"error":"Only local file documents are supported"});
        };
        let Ok(path) = path.canonicalize() else {
            return json!({"error":"Source path is unavailable"});
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return json!({"error":"Could not read source file"});
        };
        let Ok(disk_text) = String::from_utf8(bytes.clone()) else {
            return json!({"error":"Source is not a supported text representation"});
        };
        if normalise_eol(&disk_text) != normalise_eol(&doc.text) {
            return json!({"error":"Source changed on disk or editor normalised its bytes; refusing extraction"});
        }
        let Ok(formatted) = format_email(&bytes) else {
            return json!({"error":"Source format is not safely supported"});
        };
        if formatted.source_sha256 != strv(arg, "sha256") {
            return json!({"error":"Source SHA-256 changed; refusing extraction"});
        }
        let index = num(arg, "index") as usize;
        let Some(attachment) = formatted.attachments.get(index) else {
            return json!({"error":"Attachment metadata is unavailable or exceeds safety limits"});
        };
        let Some(parent) = path.parent() else {
            return json!({"error":"Source has no parent directory"});
        };
        let safe = email_forensics::safe_attachment_name(&attachment.filename, index + 1);
        let output_name = format!("{:03}-{safe}", index + 1);
        let manifest = json!({"representation":"extracted attachment derivative","source_uri":uri,"source_sha256":formatted.source_sha256,
            "filename":safe,"media_type":attachment.media_type,"transfer_encoding":attachment.transfer_encoding,"decoded_size":attachment.decoded_size,"attachment_sha256":attachment.sha256});
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
        let folder = match write_attachment_derivative(
            parent,
            &formatted.source_sha256,
            &output_name,
            &attachment.decoded,
            &manifest_bytes,
        ) {
            Ok(folder) => folder,
            Err(error) => {
                return json!({"error":format!("Attachment extraction failed safely: {error}")});
            }
        };
        json!({"directory":folder.to_string_lossy(),"attachment_sha256":attachment.sha256,"source_sha256":formatted.source_sha256})
    }

    fn open_forensics_workspace(&self, params: &Value) -> Value {
        let Some(arg) = params
            .get("arguments")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        else {
            return json!({"error":"Email Forensics could not identify the current email document."});
        };
        let uri = strv(arg, "uri");
        let Some(doc) = self.docs.get(&uri) else {
            return json!({"error":"The email document is no longer open in Zed."});
        };
        if doc.version != num(arg, "version") {
            return json!({"error":"The email changed in Zed. Save or discard the edits, then run the workspace action again."});
        }
        if !self.in_workspace(&uri) {
            return json!({"error":"Only email files inside the active Zed workspace can be authorised."});
        }
        let Some(path) = file_path(&uri) else {
            return json!({"error":"Only local email files are supported."});
        };
        let Ok(path) = path.canonicalize() else {
            return json!({"error":"The original email file is unavailable."});
        };
        if !matches!(
            path.extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("eml" | "emlx" | "mbox")
        ) {
            return json!({"error":"Open a supported .eml, .emlx or .mbox document first."});
        }
        let Ok(bytes) = std::fs::read(&path) else {
            return json!({"error":"The original email could not be read."});
        };
        let Ok(disk_text) = std::str::from_utf8(&bytes) else {
            return json!({"error":"The original email is not UTF-8 text supported by this service."});
        };
        if normalise_eol(disk_text) != normalise_eol(&doc.text) {
            return json!({"error":"This Zed document has unsaved changes. Save or discard them before analysing the original evidence."});
        }
        if format_email(&bytes).is_err() {
            return json!({"error":"The original file is not a supported email message."});
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return json!({"error":"The original email filename is not valid UTF-8."});
        };
        match self.register_evidence(name, &bytes) {
            Ok(url) => json!({"opened":true,"__show_document_uri":url}),
            Err(error) => json!({"error":error}),
        }
    }

    fn register_evidence(&self, name: &str, bytes: &[u8]) -> Result<String, String> {
        let mut slot = self.runtime.borrow_mut();
        let stale = slot
            .as_mut()
            .is_some_and(|runtime| runtime.child.try_wait().ok().flatten().is_some());
        if stale {
            *slot = None;
        }
        if slot.is_none() {
            *slot = Some(
                start_runtime()
                    .map_err(|e| format!("Could not start the local forensic service: {e}"))?,
            );
        }
        let runtime = slot.as_ref().expect("runtime started");
        let response =
            editor_register(&runtime.host, &runtime.editor_token, name, bytes).map_err(|e| {
                format!("The local forensic service could not authorise this email: {e}")
            })?;
        let url = response
            .get("launch_url")
            .and_then(Value::as_str)
            .ok_or("The local service returned an invalid launch response.")?;
        if !url.starts_with(&format!("http://{}/#access=", runtime.host)) || url.len() > 256 {
            return Err("The local service returned an unsafe workspace address.".into());
        }
        Ok(url.to_owned())
    }

    fn open_formatted(&self, params: &Value) -> Value {
        if !self.client_supports_show_document {
            return json!({"error":"This Zed client does not support opening a generated document through LSP. Use a client with window/showDocument support."});
        }
        let arg = params
            .get("arguments")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
            .or_else(|| {
                if self.docs.len() == 1 {
                    self.docs
                        .iter()
                        .next()
                        .map(|(uri, doc)| json!({"uri":uri,"version":doc.version}))
                } else {
                    None
                }
            });
        let Some(arg) = arg.as_ref() else {
            return json!({"error":"Run Open Formatted Email from the email editor's Code Actions when more than one document is open"});
        };
        let uri = strv(arg, "uri");
        let Some(doc) = self.docs.get(&uri) else {
            return json!({"error":"Source document is no longer open"});
        };
        if doc.version != num(arg, "version") {
            return json!({"error":"Source document changed; rerun the action on the current version"});
        }
        if !self.in_workspace(&uri) {
            return json!({"error":"Source is outside the active workspace"});
        }
        let Some(path) = file_path(&uri) else {
            return json!({"error":"Only local file documents are supported"});
        };
        let Ok(path) = path.canonicalize() else {
            return json!({"error":"Source path is unavailable"});
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return json!({"error":"Could not read source file"});
        };
        let Ok(disk_text) = String::from_utf8(bytes.clone()) else {
            return json!({"error":"Source is not a supported text representation"});
        };
        if normalise_eol(&disk_text) != normalise_eol(&doc.text) {
            return json!({"error":"Source changed on disk or editor normalised its bytes; refusing to create a derivative"});
        }
        let Ok(formatted) = format_email(&bytes) else {
            return json!({"error":"Source format is not safely supported"});
        };
        if !strv(arg, "sha256").is_empty() && formatted.source_sha256 != strv(arg, "sha256") {
            return json!({"error":"Source SHA-256 changed; rerun the action"});
        }
        let Some((output, output_hash)) =
            String::from_utf8(formatted.output.clone()).ok().map(|s| {
                let h = email_forensics::sha256_hex(s.as_bytes());
                (s, h)
            })
        else {
            return json!({"error":"Formatted representation is not UTF-8"});
        };
        let Some(derivative) =
            reusable_or_unique_derivative(&path, &formatted.source_sha256, &output_hash)
        else {
            return json!({"error":"Could not create a derivative without replacing existing files"});
        };
        if !derivative.exists() {
            let provenance_path =
                PathBuf::from(format!("{}.provenance.json", derivative.display()));
            let provenance = json!({"representation":"derivative examination copy; not original evidence","source_uri":uri,"source_sha256":formatted.source_sha256,"formatted_sha256":output_hash,"source_maps":formatted.source_maps,"observations":formatted.observations});
            let content = serde_json::to_vec_pretty(&provenance).unwrap_or_default();
            let mut file = match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&derivative)
            {
                Ok(file) => file,
                Err(e) => {
                    return json!({"error":format!("Could not create derivative without replacing existing evidence: {e}")});
                }
            };
            if let Err(e) = file.write_all(output.as_bytes()) {
                let _ = std::fs::remove_file(&derivative);
                return json!({"error":format!("Could not write derivative: {e}")});
            }
            if let Err(e) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&provenance_path)
                .and_then(|mut f| f.write_all(&content))
            {
                let _ = std::fs::remove_file(&derivative);
                return json!({"error":format!("Could not write derivative provenance: {e}")});
            }
        }
        json!({"opened":true,"source_sha256":formatted.source_sha256,"derivative_uri":path_uri(&derivative),"__show_document_uri":path_uri(&derivative)})
    }

    fn open_raw(&self, params: &Value) -> Value {
        if !self.client_supports_show_document {
            return json!({"error":"This Zed client does not support opening source documents through LSP."});
        }
        let arg = params
            .get("arguments")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
            .or_else(|| {
                if self.docs.len() == 1 {
                    self.docs
                        .iter()
                        .next()
                        .map(|(uri, doc)| json!({"uri":uri,"version":doc.version}))
                } else {
                    None
                }
            });
        let Some(arg) = arg.as_ref() else {
            return json!({"error":"Run Open Raw Source from the derivative editor's Code Actions when more than one document is open"});
        };
        let derivative_uri = strv(arg, "uri");
        let Some(doc) = self.docs.get(&derivative_uri) else {
            return json!({"error":"Derivative document is no longer open"});
        };
        if doc.version != num(arg, "version") {
            return json!({"error":"Derivative changed; rerun the action"});
        }
        let Some(derivative) = file_path(&derivative_uri) else {
            return json!({"error":"Only local derivative documents are supported"});
        };
        let Ok(derivative) = derivative.canonicalize() else {
            return json!({"error":"Derivative path is unavailable"});
        };
        if !self.in_workspace(&derivative_uri) {
            return json!({"error":"Derivative is outside the active workspace"});
        }
        let Ok(derivative_text) =
            std::fs::read(&derivative).and_then(|b| String::from_utf8(b).map_err(io::Error::other))
        else {
            return json!({"error":"Derivative is not a readable text document"});
        };
        if normalise_eol(&derivative_text) != normalise_eol(&doc.text) {
            return json!({"error":"Derivative changed on disk or in the editor; refusing to open its recorded source"});
        }
        let sidecar = PathBuf::from(format!("{}.provenance.json", derivative.display()));
        let Ok(meta) = std::fs::read(&sidecar)
            .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(io::Error::other))
        else {
            return json!({"error":"Derivative provenance is missing or invalid"});
        };
        let source_uri = strv(&meta, "source_uri");
        let expected = strv(&meta, "source_sha256");
        let Some(source) = file_path(&source_uri) else {
            return json!({"error":"Original source URI is invalid"});
        };
        if !self.in_workspace(&source_uri) {
            return json!({"error":"Original source is outside the active workspace"});
        }
        let Ok(source) = source.canonicalize() else {
            return json!({"error":"Original source is unavailable"});
        };
        let Ok(bytes) = std::fs::read(&source) else {
            return json!({"error":"Could not read original source"});
        };
        if email_forensics::sha256_hex(&bytes) != expected {
            return json!({"error":"Original evidence hash no longer matches the recorded derivative provenance"});
        }
        let Ok(derivative_bytes) = std::fs::read(&derivative) else {
            return json!({"error":"Could not read derivative document"});
        };
        if strv(&meta, "formatted_sha256") != email_forensics::sha256_hex(&derivative_bytes) {
            return json!({"error":"Derivative does not match its provenance record"});
        }
        json!({"opened":true,"__show_document_uri":path_uri(&source)})
    }

    fn document<'a>(&'a self, params: &Value) -> Option<(String, &'a Doc)> {
        let uri = strv(params.get("textDocument")?, "uri");
        Some((uri.clone(), self.docs.get(&uri)?))
    }
    fn in_workspace(&self, uri: &str) -> bool {
        let Some(path) = file_path(uri) else {
            return false;
        };
        let Ok(path) = path.canonicalize() else {
            return false;
        };
        self.roots
            .iter()
            .filter_map(|r| r.canonicalize().ok())
            .any(|r| path.starts_with(r))
    }
}

fn read_message<R: Read>(r: &mut R) -> io::Result<Option<Value>> {
    let mut header = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = r.read(&mut b)?;
        if n == 0 {
            return if header.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated LSP header",
                ))
            };
        }
        header.push(b[0]);
        if header.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LSP header too large",
            ));
        }
        if header.ends_with(b"\r\n\r\n") || header.ends_with(b"\n\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&header);
    let length = text
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length"))?;
    if length > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "LSP frame too large",
        ));
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
fn write_message<W: Write>(w: &mut W, msg: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(msg).map_err(io::Error::other)?;
    write!(w, "Content-Length: {}\r\n\r\n", bytes.len())?;
    w.write_all(&bytes)?;
    w.flush()
}
fn workspace_roots(p: &Value) -> Vec<PathBuf> {
    let folders: Vec<PathBuf> = p
        .get("workspaceFolders")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| file_path(&strv(x, "uri")))
        .collect();
    if !folders.is_empty() {
        return folders;
    }
    p.get("rootUri")
        .and_then(Value::as_str)
        .and_then(file_path)
        .into_iter()
        .collect()
}
fn strv(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}
fn num(v: &Value, k: &str) -> i64 {
    v.get(k).and_then(Value::as_i64).unwrap_or(0)
}
fn file_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let (authority, path) = if rest.starts_with('/') {
        ("", rest)
    } else {
        rest.split_once('/')?
    };
    if !authority.is_empty() && authority != "localhost" {
        return None;
    }
    let decoded = percent_decode(path)?;
    #[cfg(windows)]
    let decoded = if decoded.as_bytes().get(2) == Some(&b':') && decoded.starts_with('/') {
        decoded[1..].to_string()
    } else {
        decoded
    };
    Some(PathBuf::from(decoded))
}
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = hex(*b.get(i + 1)?)?;
            let l = hex(*b.get(i + 2)?)?;
            o.push((h << 4) | l);
            i += 3;
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(o).ok()
}
fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
fn path_uri(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let mut encoded = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~:".contains(&b) {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    if s.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}
fn normalise_eol(s: &str) -> String {
    s.replace("\r\n", "\n")
}
fn reusable_or_unique_derivative(
    src: &Path,
    source_hash: &str,
    output_hash: &str,
) -> Option<PathBuf> {
    let parent = src.parent()?;
    let stem = src.file_stem()?.to_string_lossy();
    let ext = src
        .extension()
        .map(|e| e.to_string_lossy().to_string())
        .unwrap_or_default();
    for i in 0..1000 {
        let suffix = if i == 0 {
            String::new()
        } else {
            format!("-{i}")
        };
        let candidate = parent.join(if ext.is_empty() {
            format!("{stem}.formatted{suffix}")
        } else {
            format!("{stem}.formatted{suffix}.{ext}")
        });
        let sidecar = PathBuf::from(format!("{}.provenance.json", candidate.display()));
        if candidate.exists() || sidecar.exists() {
            let reusable = candidate.exists()
                && sidecar.exists()
                && std::fs::read(&sidecar)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .is_some_and(|v| {
                        strv(&v, "representation").starts_with("derivative examination copy")
                            && strv(&v, "source_sha256") == source_hash
                            && strv(&v, "formatted_sha256") == output_hash
                            && std::fs::read(&candidate)
                                .ok()
                                .is_some_and(|b| email_forensics::sha256_hex(&b) == output_hash)
                    });
            if reusable {
                return Some(candidate);
            }
        } else {
            return Some(candidate);
        }
    }
    None
}
fn lsp_offset(text: &str, line: usize, character: usize) -> usize {
    let line_start = text
        .split_inclusive('\n')
        .take(line)
        .map(str::len)
        .sum::<usize>();
    let row = text
        .get(line_start..)
        .unwrap_or("")
        .split('\n')
        .next()
        .unwrap_or("");
    line_start + utf16_to_byte(row, character)
}
fn utf16_to_byte(s: &str, units: usize) -> usize {
    let mut n = 0;
    for (i, c) in s.char_indices() {
        if n >= units {
            return i;
        }
        n += c.len_utf16();
    }
    s.len()
}
fn position_offset(text: &str, p: &Value) -> usize {
    lsp_offset(text, num(p, "line") as usize, num(p, "character") as usize)
}
fn offset_position(text: &str, offset: usize) -> Value {
    let offset = offset.min(text.len());
    let safe = (0..=offset)
        .rev()
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(0);
    let prefix = &text[..safe];
    let line = prefix.bytes().filter(|b| *b == b'\n').count();
    let column = prefix.rsplit_once('\n').map_or(prefix, |(_, tail)| tail);
    json!({"line":line,"character":column.encode_utf16().count()})
}
fn header_at(text: &str, offset: usize) -> Option<(String, String)> {
    let mut start = 0;
    let mut active: Option<(usize, usize, String, String)> = None;
    for line in text.split_inclusive('\n').chain(std::iter::once("")) {
        let end = start + line.len();
        let raw = line.trim_end_matches(['\r', '\n']);
        if raw.is_empty() {
            if let Some((field_start, field_end, name, value)) = active.take()
                && offset >= field_start
                && offset <= field_end
            {
                return Some((name, value));
            }
            break;
        }
        if raw.starts_with([' ', '\t']) {
            if let Some((_, field_end, _, value)) = active.as_mut() {
                value.push(' ');
                value.push_str(raw.trim());
                *field_end = end;
            }
        } else {
            if let Some((field_start, field_end, name, value)) = active.take()
                && offset >= field_start
                && offset <= field_end
            {
                return Some((name, value));
            }
            if let Some((name, value)) = raw.split_once(':') {
                active = Some((start, end, name.to_string(), value.trim().to_string()));
            }
        }
        start = end;
    }
    active.and_then(|(field_start, field_end, name, value)| {
        if offset >= field_start && offset <= field_end {
            Some((name, value))
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_roundtrip() {
        let mut x = &b"Content-Length: 2\r\n\r\n{}"[..];
        assert_eq!(read_message(&mut x).unwrap().unwrap(), json!({}));
    }
    #[test]
    fn uri_roundtrip_space() {
        assert_eq!(
            file_path("file:///tmp/a%20b.eml").unwrap(),
            PathBuf::from("/tmp/a b.eml")
        );
    }
    #[cfg(windows)]
    #[test]
    fn windows_file_uri_roundtrip() {
        assert_eq!(
            file_path("file:///C:/Users/Case%20Files/mail.eml").unwrap(),
            PathBuf::from("C:/Users/Case Files/mail.eml")
        );
    }
    #[test]
    fn offsets_handle_utf16() {
        assert_eq!(lsp_offset("a😀b", 0, 3), 5);
    }
    #[test]
    fn header_hover_lookup() {
        assert_eq!(
            header_at("DKIM-Signature: v=1; a=rsa; d=x\n\nbody", 20)
                .unwrap()
                .0,
            "DKIM-Signature"
        );
    }

    fn temp_workspace(label: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("email-forensics-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn hover_unfolds_structured_header_but_stops_at_body() {
        let source = "Authentication-Results: mx.example.org; spf=pass\n\tsmtp.mailfrom=example.org; dkim=fail\n\nSubject: fail";
        let (name, value) = header_at(source, 68).unwrap();
        assert_eq!(name, "Authentication-Results");
        assert!(value.contains("spf=pass smtp.mailfrom=example.org; dkim=fail"));
        assert!(header_at(source, source.find("Subject").unwrap()).is_none());
    }

    #[test]
    fn publishes_structural_mime_boundary_diagnostics() {
        let uri = "file:///tmp/synthetic.eml";
        let mut server = Server {
            docs: HashMap::new(),
            roots: vec![],
            client_supports_show_document: true,
            next_client_request_id: 1,
            pending_client_requests: HashSet::new(),
            shutdown: false,
            runtime: RefCell::new(None),
        };
        server.docs.insert(
            uri.into(),
            Doc {
                version: 1,
                text: "Content-Type: multipart/mixed; boundary=outer\n\n--outer\n--wrong\nbody\n"
                    .into(),
            },
        );
        let notification = server.diagnostics(uri);
        let diagnostics = notification["params"]["diagnostics"].as_array().unwrap();
        assert!(
            diagnostics
                .iter()
                .any(|item| item["code"] == "unexpected-mime-boundary-delimiter")
        );
        assert!(
            diagnostics
                .iter()
                .any(|item| item["code"] == "missing-mime-closing-delimiter")
        );
        assert!(diagnostics.iter().all(|item| item["severity"] == 2));
    }

    #[test]
    fn ambiguous_structured_hover_reports_verbatim_observation() {
        let uri = "file:///tmp/ambiguous.eml";
        let source = "DKIM-Signature: v=1; a=\"unterminated; b=x\n\nbody";
        let mut server = Server {
            docs: HashMap::new(),
            roots: Vec::new(),
            client_supports_show_document: true,
            next_client_request_id: 1,
            pending_client_requests: HashSet::new(),
            shutdown: false,
            runtime: RefCell::new(None),
        };
        server.docs.insert(
            uri.into(),
            Doc {
                version: 1,
                text: source.into(),
            },
        );
        let hover =
            server.hover(&json!({"textDocument":{"uri":uri},"position":{"line":0,"character":2}}));
        assert!(
            hover["contents"]["value"]
                .as_str()
                .unwrap()
                .contains("retained verbatim")
        );
    }

    #[test]
    fn derivative_code_action_never_writes_over_source() {
        let root = temp_workspace("derivative");
        let source = root.join("message.eml");
        let bytes = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org\n\nbody";
        std::fs::write(&source, bytes).unwrap();
        let uri = path_uri(&source);
        let mut server = Server {
            docs: HashMap::new(),
            roots: vec![root.clone()],
            client_supports_show_document: true,
            next_client_request_id: 1,
            pending_client_requests: HashSet::new(),
            shutdown: false,
            runtime: RefCell::new(None),
        };
        server.docs.insert(
            uri.clone(),
            Doc {
                version: 7,
                text: String::from_utf8(bytes.to_vec()).unwrap(),
            },
        );
        let actions=server.code_actions(&json!({"textDocument":{"uri":uri},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":55}}}));
        let formatted = actions
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["command"]["command"] == "emailForensics.openFormattedEmail")
            .unwrap();
        let action = &formatted["command"];
        assert_eq!(action["command"], "emailForensics.openFormattedEmail");
        assert_eq!(formatted["title"], "Open Formatted Email");
        assert_eq!(std::fs::read(&source).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn email_workspace_launcher_is_a_discoverable_code_action_even_when_buffer_is_unsaved() {
        let root = temp_workspace("workspace-action");
        let source = root.join("selected.eml");
        std::fs::write(&source, b"From: a@example.test\n\nbody\n").unwrap();
        let uri = path_uri(&source);
        let mut server = Server {
            docs: HashMap::new(),
            roots: vec![root.clone()],
            client_supports_show_document: true,
            next_client_request_id: 1,
            pending_client_requests: HashSet::new(),
            shutdown: false,
            runtime: RefCell::new(None),
        };
        server.docs.insert(
            uri.clone(),
            Doc {
                version: 4,
                text: "From: edited@example.test\n\nbody\n".into(),
            },
        );
        let actions=server.code_actions(&json!({"textDocument":{"uri":uri},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}}}));
        let action = actions
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["title"] == "Open Email Forensics Workspace")
            .unwrap();
        assert_eq!(
            action["command"]["command"],
            "emailForensics.openForensicsWorkspace"
        );
        let result=server.execute_command(&json!({"command":"emailForensics.openForensicsWorkspace","arguments":[{"uri":uri,"version":4}]}));
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("unsaved changes")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_formatted_command_creates_reuses_and_opens_hashed_derivative() {
        let root = temp_workspace("open-formatted");
        let source = root.join("suspicious-payment.eml");
        let bytes = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=mail\nAuthentication-Results: mx.example.org; spf=fail; dkim=pass; dmarc=fail\n\nbody\n";
        std::fs::write(&source, bytes).unwrap();
        let uri = path_uri(&source);
        let mut server = Server {
            docs: HashMap::new(),
            roots: vec![root.clone()],
            client_supports_show_document: true,
            next_client_request_id: 1,
            pending_client_requests: HashSet::new(),
            shutdown: false,
            runtime: RefCell::new(None),
        };
        server.docs.insert(
            uri.clone(),
            Doc {
                version: 3,
                text: String::from_utf8(bytes.to_vec()).unwrap(),
            },
        );
        let digest = format_email(bytes).unwrap().source_sha256;
        let params = json!({"command":"emailForensics.openFormattedEmail","arguments":[{"uri":uri,"version":3,"sha256":digest}]});
        let result = server.execute_command(&params);
        assert_eq!(result["opened"], true);
        let derivative_uri = result["__show_document_uri"].as_str().unwrap();
        assert!(derivative_uri.ends_with("suspicious-payment.formatted.eml"));
        let derivative = file_path(derivative_uri).unwrap();
        let output = std::fs::read_to_string(&derivative).unwrap();
        assert!(output.contains("DKIM-Signature:\n    v=1;\n    a=rsa-sha256;"));
        assert!(output.contains("Authentication-Results:\n    mx.example.org;\n    spf=fail;\n    dkim=pass;\n    dmarc=fail"));
        let sidecar: Value = serde_json::from_slice(
            &std::fs::read(format!("{}.provenance.json", derivative.display())).unwrap(),
        )
        .unwrap();
        assert_eq!(sidecar["source_sha256"], digest);
        assert_eq!(
            email_forensics::sha256_hex(&std::fs::read(&source).unwrap()),
            digest
        );
        let second = server.execute_command(&params);
        assert_eq!(second["__show_document_uri"], result["__show_document_uri"]);
        assert_eq!(std::fs::read(&source).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn explicit_extraction_creates_hashed_derivative_and_preserves_source() {
        let root = temp_workspace("extract");
        let source = root.join("part.eml");
        let bytes = b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: application/octet-stream; name=\"sample.bin\"\nContent-Disposition: attachment; filename=\"sample.bin\"\nContent-Transfer-Encoding: base64\n\nAAECAwQ=\n--x--\n";
        std::fs::write(&source, bytes).unwrap();
        let uri = path_uri(&source);
        let mut server = Server {
            docs: HashMap::new(),
            roots: vec![root.clone()],
            client_supports_show_document: true,
            next_client_request_id: 1,
            pending_client_requests: HashSet::new(),
            shutdown: false,
            runtime: RefCell::new(None),
        };
        server.docs.insert(
            uri.clone(),
            Doc {
                version: 2,
                text: String::from_utf8(bytes.to_vec()).unwrap(),
            },
        );
        let formatted = format_email(bytes).unwrap();
        let result=server.execute_command(&json!({"command":"emailForensics.extractAttachment","arguments":[{"uri":uri,"version":2,"index":0,"sha256":formatted.source_sha256}]}));
        assert!(result.get("error").is_none(), "{result}");
        let directory = PathBuf::from(result["directory"].as_str().unwrap());
        assert_eq!(
            std::fs::read(directory.join("001-sample.bin")).unwrap(),
            [0, 1, 2, 3, 4]
        );
        assert!(directory.join("provenance.json").is_file());
        assert_eq!(std::fs::read(source).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn extraction_refuses_symlink_collision_and_never_writes_through_it() {
        use std::os::unix::fs::symlink;
        let root = temp_workspace("extract-symlink");
        let outside = temp_workspace("extract-outside");
        let digest = "0123456789ab";
        let collision = root.join(format!("email-attachments-{digest}"));
        symlink(&outside, &collision).unwrap();
        let sentinel = outside.join("001-payload.bin");
        std::fs::write(&sentinel, b"keep").unwrap();
        let result =
            write_attachment_derivative(&root, digest, "001-payload.bin", b"derived", b"{}")
                .unwrap();
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
        assert_ne!(result, collision);
        assert_eq!(
            std::fs::read(result.join("001-payload.bin")).unwrap(),
            b"derived"
        );
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn extraction_refuses_a_symlink_in_the_parent_path() {
        use std::os::unix::fs::symlink;
        let root = temp_workspace("extract-parent-link");
        let outside = temp_workspace("extract-parent-target");
        let link = root.join("redirect");
        symlink(&outside, &link).unwrap();
        let result = write_attachment_derivative(&link, "fedcba987654", "001-x.bin", b"x", b"{}");
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn extraction_does_not_overwrite_existing_derivative_files() {
        let root = temp_workspace("extract-existing");
        let digest = "abcdef012345";
        let first = write_attachment_derivative(&root, digest, "001-x.bin", b"x", b"{}").unwrap();
        assert!(write_attachment_derivative(&root, digest, "001-x.bin", b"new", b"{}").is_ok());
        assert_eq!(std::fs::read(first.join("001-x.bin")).unwrap(), b"x");
        std::fs::remove_dir_all(root).unwrap();
    }
}
