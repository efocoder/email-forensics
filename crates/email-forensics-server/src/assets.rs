use super::*;
use axum::{body::Bytes, http::Uri};
use std::{fs, io};

#[derive(Default)]
pub(crate) struct Assets(HashMap<String, (&'static str, Bytes)>);
impl Assets {
    pub fn load(dir: Option<&Path>) -> io::Result<Self> {
        let mut assets = Self::default();
        let Some(dir) = dir else { return Ok(assets) };
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let mime = if name == "index.html" {
                "text/html; charset=utf-8"
            } else if name.ends_with(".js") {
                "text/javascript"
            } else if name.ends_with(".css") {
                "text/css"
            } else {
                continue;
            };
            assets
                .0
                .insert(name, (mime, Bytes::from(fs::read(entry.path())?)));
        }
        if !assets.0.contains_key("index.html") {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Missing compiled ui/index.html",
            ));
        }
        Ok(assets)
    }
}
pub(super) async fn serve(State(app): State<App>, uri: Uri) -> Result<Response> {
    let path = uri.path();
    let key = match path {
        "/" => "index.html",
        p => p.strip_prefix('/').unwrap_or(p),
    };
    // Serve application routes through Angular's router, while missing asset
    // files remain 404s. /api/v1 is handled by the API router above.
    let key = if let Some(asset) = app.assets.0.get(key) {
        return Ok(([("content-type", asset.0)], asset.1.clone()).into_response());
    } else if !path.rsplit('/').next().unwrap_or("").contains('.') {
        "index.html"
    } else {
        return Err(MISSING);
    };
    let (mime, body) = app.assets.0.get(key).ok_or(MISSING)?;
    Ok(([("content-type", *mime)], body.clone()).into_response())
}
