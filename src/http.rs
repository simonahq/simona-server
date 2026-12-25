use crate::service::Service;
use crate::{catalog, push::Push, store::*};
use http_body_util::{BodyExt, Limited, StreamBody};
use hyper::{
    Request, Response,
    body::{Bytes, Frame, Incoming},
    service::service_fn,
};
use tokio_stream::wrappers::ReceiverStream;
use loader_api::{
    AdminRoute, ClientRoute, EndpointConfig, MIME_BIN, MIME_JSON, MIME_SSE, MIME_TEXT, Route,
};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

pub type Shared = Arc<Mutex<Service>>;
pub type Body =
    http_body_util::combinators::UnsyncBoxBody<hyper::body::Bytes, std::convert::Infallible>;

fn response(status: u16, mime: &str, text: String) -> Response<Body> {
    message(
        status,
        mime,
        http_body_util::Full::new(hyper::body::Bytes::from(text)).boxed_unsync(),
    )
}

fn binary_response(status: u16, data: Vec<u8>) -> Response<Body> {
    message(
        status,
        MIME_BIN,
        http_body_util::Full::new(Bytes::from(data)).boxed_unsync(),
    )
}

const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
struct ChunkCache {
    map: HashMap<(String, u64), Bytes>,
    order: VecDeque<(String, u64)>,
    total_bytes: usize,
}

impl ChunkCache {
    fn get(&self, blob_id: &str, seq: u64) -> Option<Bytes> {
        self.map.get(&(blob_id.to_owned(), seq)).cloned()
    }

    fn insert(&mut self, blob_id: String, seq: u64, data: Bytes) {
        let len = data.len();
        if len > MAX_CACHE_BYTES / 4 {
            return;
        }
        let key = (blob_id, seq);
        if self.map.contains_key(&key) {
            return;
        }
        while self.total_bytes + len > MAX_CACHE_BYTES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.map.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
        }
        self.total_bytes += len;
        self.order.push_back(key.clone());
        self.map.insert(key, data);
    }
}

fn stream_blob_response(
    state: Shared,
    cache: Arc<Mutex<ChunkCache>>,
    blob_id: String,
    chunks: u64,
) -> Response<Body> {
    let (tx, rx) = tokio::sync::mpsc::channel::<
        std::result::Result<Frame<Bytes>, std::convert::Infallible>,
    >(4);
    tokio::task::spawn_blocking(move || {
        for seq in 0..chunks {
            let cached = cache.lock().ok().and_then(|c| c.get(&blob_id, seq));
            let chunk = match cached {
                Some(b) => b,
                None => {
                    let raw = {
                        let Ok(app) = state.lock() else {
                            break;
                        };
                        match app.store.read_chunk_raw(&blob_id, seq) {
                            Ok(c) => c,
                            Err(_) => break,
                        }
                    };
                    let b = Bytes::from(raw);
                    if let Ok(mut c) = cache.lock() {
                        c.insert(blob_id.clone(), seq, b.clone());
                    }
                    b
                }
            };
            if tx.blocking_send(Ok(Frame::data(chunk))).is_err() {
                break;
            }
        }
    });
    let body = StreamBody::new(ReceiverStream::new(rx)).boxed_unsync();
    message(200, MIME_BIN, body)
}

fn message(status: u16, mime: &str, body: Body) -> Response<Body> {
    let ct = if mime.starts_with("text/") || mime == MIME_JSON {
        format!("{mime}; charset=utf-8")
    } else {
        mime.to_owned()
    };
    Response::builder()
        .status(status)
        .header("Content-Type", ct)
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY")
        .header("Referrer-Policy", "no-referrer")
        .header("Cross-Origin-Opener-Policy", "same-origin")
        .header("Cross-Origin-Resource-Policy", "same-origin")
        .header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        .header(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        .body(body)
        .unwrap()
}

#[derive(Default)]
struct IpLimiter {
    hits: HashMap<String, VecDeque<Instant>>,
}

impl IpLimiter {
    fn allow(&mut self, ip: &str, max_per_sec: usize) -> bool {
        let now = Instant::now();
        if self.hits.len() > 4096 {
            self.hits.retain(|_, q| {
                q.back()
                    .is_some_and(|t| now.duration_since(*t).as_secs() < 5)
            });
        }
        let q = self.hits.entry(ip.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t).as_secs() >= 1)
        {
            q.pop_front();
        }
        if q.len() >= max_per_sec {
            return false;
        }
        q.push_back(now);
        true
    }
}

fn client_peer(req: &Request<Incoming>, socket_ip: std::net::IpAddr) -> String {
    if socket_ip.is_loopback()
        && let Some(val) = req
            .headers()
            .get("x-real-ip")
            .or_else(|| req.headers().get("x-forwarded-for"))
            .and_then(|v| v.to_str().ok())
        && let Some(first) = val.split(',').next().map(str::trim)
        && let Ok(parsed) = first.parse::<std::net::IpAddr>()
    {
        return parsed.to_string();
    }
    socket_ip.to_string()
}

#[allow(clippy::too_many_arguments)]
async fn route(
    req: Request<Incoming>,
    state: Shared,
    push: Push,
    limiter: Arc<Mutex<IpLimiter>>,
    raw_limiter: Arc<Mutex<IpLimiter>>,
    chunk_cache: Arc<Mutex<ChunkCache>>,
    socket_ip: std::net::IpAddr,
    streaming: Arc<std::sync::atomic::AtomicBool>,
    endpoint: EndpointConfig,
    panel_enabled: bool,
    panel_prefix: Arc<String>,
) -> Result<Response<Body>> {
    let peer = client_peer(&req, socket_ip);
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !endpoint.host_allowed(host) {
        return Err(403);
    }
    {
        let mut lim = limiter.lock().map_err(|_| 500u16)?;
        if !lim.allow(&peer, 120) {
            return Err(429);
        }
    }
    let path = req.uri().path().to_owned();
    if req.method() == "GET" {
        if let Some(rest) = path.strip_prefix("/raw/") {
            {
                let mut lim = raw_limiter.lock().map_err(|_| 500u16)?;
                if !lim.allow(&peer, 30) {
                    return Err(429);
                }
            }
            let (id, blob) = rest.split_once('/').ok_or(404u16)?;
            if blob.is_empty() || blob.contains('/') {
                return Err(404);
            }
            let token = req
                .uri()
                .query()
                .unwrap_or("")
                .split('&')
                .find_map(|pair| pair.strip_prefix("k="))
                .unwrap_or("");
            let id = id.to_owned();
            let blob = blob.to_owned();
            let token = token.to_owned();
            let shared = state.clone();
            let text = tokio::task::spawn_blocking(move || {
                let app = shared.lock().map_err(|_| 500u16)?;
                catalog::raw_text(&app.store, &id, &blob, &token)
            })
            .await
            .map_err(|_| 500u16)??;
            return Ok(response(200, MIME_TEXT, text));
        }
        if let Some(rest) = path.strip_prefix("/update/") {
            {
                let mut lim = raw_limiter.lock().map_err(|_| 500u16)?;
                if !lim.allow(&peer, 20) {
                    return Err(429);
                }
            }
            let (platform, blob) = rest.split_once('/').ok_or(404u16)?;
            if !matches!(platform, "linux" | "windows")
                || !loader_api::valid_blob_id(blob)
            {
                return Err(404);
            }
            let token = req
                .uri()
                .query()
                .unwrap_or("")
                .split('&')
                .find_map(|pair| pair.strip_prefix("k="))
                .unwrap_or("")
                .to_owned();
            let platform = platform.to_owned();
            let blob = blob.to_owned();
            let shared = state.clone();
            let (blob_id, chunks) = tokio::task::spawn_blocking(move || {
                let app = shared.lock().map_err(|_| 500u16)?;
                let rel = app.store.get_client_release(&platform)?.ok_or(404u16)?;
                let rel_blob = rel["blob"].as_str().ok_or(404u16)?;
                let sha256 = rel["sha256"].as_str().ok_or(404u16)?;
                if rel_blob != blob
                    || !app.store.verify_update_token(&platform, &blob, sha256, &token)
                {
                    return Err(404);
                }
                let chunks = app.store.blob_chunks_count(&blob)?;
                Ok::<_, u16>((blob, chunks))
            })
            .await
            .map_err(|_| 500u16)??;
            return Ok(stream_blob_response(state, chunk_cache, blob_id, chunks));
        }
        if let Some(rest) = path.strip_prefix("/u/") {
            match rest {
                "tokens.css" => {
                    return Ok(response(
                        200,
                        "text/css",
                        include_str!("../panel/helpers/css/tokens.css").into(),
                    ));
                }
                "style.css" => {
                    return Ok(response(
                        200,
                        "text/css",
                        include_str!("../panel/user/style.css").into(),
                    ));
                }
                "mark.svg" => {
                    return Ok(response(
                        200,
                        "image/svg+xml",
                        include_str!("../panel/helpers/mark.svg").into(),
                    ));
                }
                _ => {}
            }
            {
                let mut lim = raw_limiter.lock().map_err(|_| 500u16)?;
                if !lim.allow(&peer, 30) {
                    return Err(429);
                }
            }
            let (nick, tok) = rest.trim_end_matches('/').split_once('/').ok_or(404u16)?;
            if nick.is_empty() || tok.is_empty() || tok.contains('/') {
                return Err(404);
            }
            let nick = nick.to_owned();
            let tok = tok.to_owned();
            let shared = state.clone();
            let html = tokio::task::spawn_blocking(move || {
                let app = shared.lock().map_err(|_| 500u16)?;
                crate::portal::render_user_page(&app.store, &nick, &tok)
            })
            .await
            .map_err(|_| 500u16)??;
            return Ok(response(200, "text/html", html));
        }
        #[cfg(feature = "panel")]
        if panel_enabled {
            let panel_path = if panel_prefix.is_empty() {
                Some(path.as_str())
            } else {
                path.strip_prefix(panel_prefix.as_str())
                    .map(|rest| if rest.is_empty() { "/" } else { rest })
            };
            if let Some(sub) = panel_path {
                let (mime, body) = match sub {
                    "/" => ("text/html", include_str!("../panel/admin/index.html")),
                    "/mark.svg" => ("image/svg+xml", include_str!("../panel/helpers/mark.svg")),
                    "/style.css" => ("text/css", include_str!("../panel/admin/style.css")),
                    "/css/tokens.css" => ("text/css", include_str!("../panel/helpers/css/tokens.css")),
                    "/css/base.css" => ("text/css", include_str!("../panel/helpers/css/base.css")),
                    "/css/layout.css" => ("text/css", include_str!("../panel/admin/css/layout.css")),
                    "/css/components.css" => ("text/css", include_str!("../panel/admin/css/components.css")),
                    "/css/modals.css" => ("text/css", include_str!("../panel/admin/css/modals.css")),
                    "/helpers/api.js" => ("text/javascript", include_str!("../panel/dist/helpers/api.js")),
                    "/helpers/controls.js" => ("text/javascript", include_str!("../panel/dist/helpers/controls.js")),
                    "/admin/files.js" => ("text/javascript", include_str!("../panel/dist/admin/files.js")),
                    "/admin/panel.js" => ("text/javascript", include_str!("../panel/dist/admin/panel.js")),
                    "/admin/tabs/accounts.js" => ("text/javascript", include_str!("../panel/dist/admin/tabs/accounts.js")),
                    "/admin/tabs/activity.js" => ("text/javascript", include_str!("../panel/dist/admin/tabs/activity.js")),
                    "/admin/tabs/invites.js" => ("text/javascript", include_str!("../panel/dist/admin/tabs/invites.js")),
                    "/admin/tabs/releases.js" => ("text/javascript", include_str!("../panel/dist/admin/tabs/releases.js")),
                    _ => return Err(404),
                };
                return Ok(response(200, mime, body.into()));
            }
        }
        let _ = (panel_enabled, &panel_prefix);
        return Err(404);
    }
    let Some(op) = path.strip_prefix("/api/") else {
        return Err(400);
    };
    if req.method() != "POST" {
        return Err(400);
    }
    let parsed_route = Route::from_op(op).ok_or(403u16)?;
    let token = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_owned();

    if parsed_route == Route::Admin(AdminRoute::UploadChunk) {
        if req
            .headers()
            .get("content-type")
            .is_none_or(|v| v != MIME_BIN)
        {
            return Err(400);
        }
        let upload_id = req
            .headers()
            .get("x-upload-id")
            .and_then(|v| v.to_str().ok())
            .ok_or(400u16)?
            .to_owned();
        let seq: u64 = req
            .headers()
            .get("x-chunk-seq")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .ok_or(400u16)?;
        let bytes = Limited::new(req.into_body(), MAX_CHUNK_BODY)
            .collect()
            .await
            .map_err(|_| 413u16)?
            .to_bytes();
        let shared = state.clone();
        let data = tokio::task::spawn_blocking(move || {
            let mut app = shared.lock().map_err(|_| 500u16)?;
            let (_, panel, _) = app.session_for(&token, &peer)?;
            if !panel {
                return Err(403);
            }
            app.store.upload_chunk(&upload_id, seq, &bytes)
        })
        .await
        .map_err(|_| 500u16)??;
        return Ok(response(200, MIME_JSON, data.to_string()));
    }

    if req
        .headers()
        .get("content-type")
        .is_none_or(|v| v != MIME_JSON)
    {
        return Err(400);
    }

    if parsed_route == Route::Client(ClientRoute::BlobGet) {
        let bytes = Limited::new(req.into_body(), 8192)
            .collect()
            .await
            .map_err(|_| 413u16)?
            .to_bytes();
        let input: Value = serde_json::from_slice(&bytes).map_err(|_| 400u16)?;
        let seq = input.get("seq").and_then(Value::as_u64);
        let shared = state.clone();
        if let Some(seq) = seq {
            let chunk = tokio::task::spawn_blocking(move || {
                let mut app = shared.lock().map_err(|_| 500u16)?;
                let (user, panel, platform) = app.session_for(&token, &peer)?;
                let blob_id = input["blob"].as_str().ok_or(400u16)?;
                if !panel {
                    let item_id = input["id"].as_str().ok_or(400u16)?;
                    catalog::authorize_client_blob(
                        &app.store.data,
                        &user,
                        platform,
                        item_id,
                        blob_id,
                    )?;
                }
                app.store.read_chunk_raw(blob_id, seq)
            })
            .await
            .map_err(|_| 500u16)??;
            return Ok(binary_response(200, chunk));
        }
        let (blob_id, chunks) = tokio::task::spawn_blocking(move || {
            let mut app = shared.lock().map_err(|_| 500u16)?;
            let (user, panel, platform) = app.session_for(&token, &peer)?;
            let blob_id = input["blob"].as_str().ok_or(400u16)?.to_owned();
            if !panel {
                let item_id = input["id"].as_str().ok_or(400u16)?;
                catalog::authorize_client_blob(
                    &app.store.data,
                    &user,
                    platform,
                    item_id,
                    &blob_id,
                )?;
            }
            let chunks = app.store.blob_chunks_count(&blob_id)?;
            Ok::<_, u16>((blob_id, chunks))
        })
        .await
        .map_err(|_| 500u16)??;
        return Ok(stream_blob_response(state, chunk_cache, blob_id, chunks));
    }

    let limit = if matches!(
        parsed_route,
        Route::Admin(AdminRoute::Publish | AdminRoute::Save)
    ) {
        2 * 1024 * 1024
    } else {
        65536
    };
    let req_agent = crate::audit::agent(
        req.headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
    );
    let bytes = Limited::new(req.into_body(), limit)
        .collect()
        .await
        .map_err(|_| 413u16)?
        .to_bytes();
    let input: Value = serde_json::from_slice(&bytes).map_err(|_| 400u16)?;

    let should_sign = matches!(
        parsed_route,
        Route::Client(
            ClientRoute::Login
                | ClientRoute::Register
                | ClientRoute::RememberLogin
                | ClientRoute::Catalog
                | ClientRoute::ClientUpdate
        )
    );
    if parsed_route == Route::Client(ClientRoute::ClientUpdate) {
        let mut lim = raw_limiter.lock().map_err(|_| 500u16)?;
        if !lim.allow(&peer, 10) {
            return Err(429);
        }
    }
    let op_owned = op.to_owned();
    let shared = state.clone();
    let bearer = token.clone();
    let (data, sig) = tokio::task::spawn_blocking(move || {
        let mut app = shared.lock().map_err(|_| 500u16)?;
        let res = app.dispatch(&op_owned, input, &bearer, &peer, req_agent)?;
        let sig = if should_sign {
            let body = res.to_string();
            Some(app.store.sign_response(body.as_bytes()))
        } else {
            None
        };
        Ok::<_, u16>((res, sig))
    })
    .await
    .map_err(|_| 500u16)
    .and_then(|r| {
        push.notify(parsed_route, r.is_ok());
        r
    })?;
    if parsed_route == Route::Client(ClientRoute::Subscribe) {
        let body = push.stream(state, &token, data["panel"] == true)?;
        streaming.store(true, std::sync::atomic::Ordering::Release);
        return Ok(message(200, MIME_SSE, body));
    }
    let mut resp = response(200, MIME_JSON, data.to_string());
    if let Some(sig) = sig
        && let Ok(val) = sig.parse()
    {
        resp.headers_mut().insert("x-loader-sig", val);
    }
    Ok(resp)
}

pub async fn serve(state: Shared, panel_enabled: bool) -> std::io::Result<()> {
    let push = Push::new();
    let endpoint = EndpointConfig::resolve();
    endpoint.validate().map_err(std::io::Error::other)?;
    let host = endpoint.bind_host(std::env::var("LOADER_CONTAINER").as_deref() == Ok("1"));
    let port = endpoint.port();
    let listener = TcpListener::bind((host, port)).await?;
    let mode = if panel_enabled && cfg!(feature = "panel") {
        "API + Web Panel"
    } else {
        "API only (panel disabled)"
    };
    println!("Simona Server ({mode}) running at http://127.0.0.1:{port}/ · Stop with Ctrl+C");
    let panel_prefix = Arc::new(
        std::env::var("SIMONA_PANEL_PREFIX")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| s.len() >= 16 && s.starts_with('/'))
            .unwrap_or_default(),
    );
    let slots = Arc::new(Semaphore::new(256));
    let conn_limiter = Arc::new(Mutex::new(IpLimiter::default()));
    let req_limiter = Arc::new(Mutex::new(IpLimiter::default()));
    let raw_limiter = Arc::new(Mutex::new(IpLimiter::default()));
    let chunk_cache = Arc::new(Mutex::new(ChunkCache::default()));
    let mut start = Instant::now();
    let mut count = 0;
    loop {
        let (socket, addr) = listener.accept().await?;
        let socket_ip = addr.ip();
        let ip = socket_ip.to_string();
        if start.elapsed() >= Duration::from_secs(1) {
            start = Instant::now();
            count = 0
        }
        if count >= 200 {
            continue;
        }
        count += 1;
        if conn_limiter.lock().is_ok_and(|mut l| !l.allow(&ip, 64)) {
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let state = state.clone();
        let push = push.clone();
        let req_limiter = req_limiter.clone();
        let raw_limiter = raw_limiter.clone();
        let chunk_cache = chunk_cache.clone();
        let ep = endpoint.clone();
        let panel_prefix = panel_prefix.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let live = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = live.clone();
            let handler = service_fn(move |req| {
                let state = state.clone();
                let push = push.clone();
                let flag = flag.clone();
                let req_limiter = req_limiter.clone();
                let raw_limiter = raw_limiter.clone();
                let chunk_cache = chunk_cache.clone();
                let ep = ep.clone();
                let panel_prefix = panel_prefix.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        route(
                            req,
                            state,
                            push,
                            req_limiter,
                            raw_limiter,
                            chunk_cache,
                            socket_ip,
                            flag,
                            ep,
                            panel_enabled,
                            panel_prefix,
                        )
                        .await
                        .unwrap_or_else(|s| response(s, MIME_JSON, "{}".into())),
                    )
                }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .keep_alive(true)
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(32768)
                .serve_connection(hyper_util::rt::TokioIo::new(socket), handler);
            tokio::pin!(conn);
            if timeout(Duration::from_secs(120), &mut conn).await.is_err()
                && live.load(std::sync::atomic::Ordering::Acquire)
            {
                let _ = timeout(Duration::from_secs(1800), conn).await;
            }
        });
    }
}
