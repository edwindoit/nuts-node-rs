//! Normalize supported Nuts SQLite URI forms without letting query parameters
//! turn read-only or in-memory databases into writable files.
use nuts_core::{Error, Result};
use percent_encoding::percent_decode_str;
use std::{io::ErrorKind, path::Path};
use tokio::fs;
use url::Url;

pub(super) async fn default_path(dir: &Path) -> Result<String> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.recursive(true).create(dir).await?;
    let path = dir.join("sqlite.db");
    file_url(&path, true).await
}

pub(super) async fn normalize(raw: &str) -> Result<(String, bool)> {
    let raw = raw.strip_prefix("file:").unwrap_or(raw);
    let (path, params) = raw.split_once('?').unwrap_or((raw, ""));
    let path = path.strip_prefix("//").unwrap_or(path);
    let path = percent_decode_str(path)
        .decode_utf8()
        .map_err(|_| Error::invalid("invalid SQLite filename"))?;
    let mut mode = None;
    for (name, value) in url::form_urlencoded::parse(params.as_bytes()) {
        match name.as_ref() {
            "mode" if mode.is_none() => mode = Some(value),
            "mode" | "immutable" => return Err(Error::invalid("unsupported SQLite mode")),
            // The pool enforces foreign keys, WAL and a bounded busy timeout.
            "_pragma" | "journal_mode" | "journal_mode(WAL)" | "cache" => {}
            _ => return Err(Error::invalid("unsupported SQLite option")),
        }
    }
    let create = match mode.as_deref() {
        Some("memory") => return Ok(("sqlite::memory:".into(), true)),
        Some("rw") => false,
        Some("rwc") | None => true,
        _ => return Err(Error::invalid("unsupported SQLite mode")),
    };
    if path == ":memory:" {
        return Ok(("sqlite::memory:".into(), true));
    }
    if path.is_empty() || path.contains('\0') {
        return Err(Error::invalid("invalid SQLite filename"));
    }
    Ok((file_url(Path::new(path.as_ref()), create).await?, false))
}

async fn file_url(path: &Path, create: bool) -> Result<String> {
    let path = std::path::absolute(path)?;
    if create {
        // Use the same mode for every new DB. SQLite inherits it for its WAL.
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        if let Err(e) = opts.open(&path).await
            && e.kind() != ErrorKind::AlreadyExists
        {
            return Err(e.into());
        }
    }
    if !fs::symlink_metadata(&path).await?.is_file() {
        return Err(Error::invalid("SQLite database must be a regular file"));
    }
    let url = Url::from_file_path(path).map_err(|_| Error::invalid("invalid SQLite filename"))?;
    Ok(format!("sqlite://{}?mode=rw", url.path()))
}
