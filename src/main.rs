use axum::{
    body::Bytes,
    extract::{
        ws::{rejection::WebSocketUpgradeRejection, Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    env,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

const DNS_CACHE_TTL_SECS: u64 = 120;
const DNS_CACHE_MAX: usize = 1000;
const RELAY_BUF_SIZE: usize = 65536; // 64 KiB 单连接转发缓冲

struct AppState {
    uuid_bytes: [u8; 16],
    sub_response: Bytes,
    max_msg_size: usize,
    conn_limit: Arc<Semaphore>,
    dns_cache: Mutex<HashMap<String, (Ipv4Addr, Instant)>>,
}

enum TargetHost<'a> {
    Ipv4(Ipv4Addr),
    Domain(&'a str),
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("Invalid hex character in UUID"),
    }
}

fn parse_uuid(s: &str) -> [u8; 16] {
    let hex: Vec<u8> = s.bytes().filter(|&b| b != b'-').collect();
    assert_eq!(hex.len(), 32, "UUID must contain 32 hex digits");
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (hex_val(hex[i * 2]) << 4) | hex_val(hex[i * 2 + 1]);
    }
    out
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn extract_early_data(headers: &HeaderMap, uuid_bytes: &[u8; 16]) -> Option<Vec<u8>> {
    let header = headers.get("sec-websocket-protocol")?.to_str().ok()?;
    if header.len() > 4096 {
        return None;
    }
    let b64 = header.split(',').next()?.trim().trim_end_matches('=');
    let raw = URL_SAFE_NO_PAD.decode(b64).ok()?;
    if raw.len() >= 18 && raw[0] == 0 && &raw[1..17] == uuid_bytes {
        Some(raw)
    } else {
        None
    }
}

fn parse_vless_header<'a>(
    data: &'a [u8],
    uuid_bytes: &[u8; 16],
) -> Option<(TargetHost<'a>, u16, &'a [u8])> {
    if data.len() < 18 || data[0] != 0 || &data[1..17] != uuid_bytes {
        return None;
    }

    let opt_len = data[17] as usize;
    let mut idx = 18 + opt_len;
    if idx + 4 > data.len() || data[idx] != 1 {
        return None; // 仅处理 TCP (cmd = 1)
    }

    let port = u16::from_be_bytes([data[idx + 1], data[idx + 2]]);
    let atyp = data[idx + 3];
    idx += 4;

    let host = match atyp {
        1 => {
            if idx + 4 > data.len() {
                return None;
            }
            let ip = Ipv4Addr::new(data[idx], data[idx + 1], data[idx + 2], data[idx + 3]);
            idx += 4;
            TargetHost::Ipv4(ip)
        }
        2 => {
            if idx + 1 > data.len() {
                return None;
            }
            let host_len = data[idx] as usize;
            idx += 1;
            if idx + host_len > data.len() {
                return None;
            }
            let domain = std::str::from_utf8(&data[idx..idx + host_len]).ok()?;
            idx += host_len;
            TargetHost::Domain(domain)
        }
        _ => return None, // 纯 IPv4，拒绝 IPv6 (atyp == 3) 及未知地址类型
    };

    Some((host, port, &data[idx..]))
}

async fn resolve_ipv4(state: &AppState, host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return None;
    }

    let now = Instant::now();
    {
        let cache = state.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&(ip, expires_at)) = cache.get(host) {
            if expires_at > now {
                return Some(ip);
            }
        }
    }

    let addrs = timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 0)))
        .await
        .ok()?
        .ok()?;
    let ip = addrs
        .filter_map(|addr| match addr {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
        .next()?;

    let mut cache = state.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= DNS_CACHE_MAX {
        cache.retain(|_, &mut (_, exp)| exp > now);
        if cache.len() >= DNS_CACHE_MAX {
            if let Some(evict_key) = cache.keys().next().cloned() {
                cache.remove(&evict_key);
            }
        }
    }
    cache.insert(
        host.to_owned(),
        (ip, now + Duration::from_secs(DNS_CACHE_TTL_SECS)),
    );
    Some(ip)
}

async fn ws_handler(
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let Ok(ws) = ws else {
        return (
            StatusCode::FORBIDDEN,
            [("content-type", "text/plain")],
            "403 Forbidden",
        )
            .into_response();
    };

    let Ok(permit) = state.conn_limit.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("content-type", "text/plain")],
            "503 Service Unavailable",
        )
            .into_response();
    };

    let early_data = extract_early_data(&headers, &state.uuid_bytes);
    let max_size = state.max_msg_size;

    ws.max_message_size(max_size)
        .max_frame_size(max_size)
        .on_upgrade(move |socket| handle_socket(socket, state, early_data, permit))
}

async fn handle_socket(
    socket: WebSocket,
    state: Arc<AppState>,
    early_data: Option<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let first_data: Bytes = match early_data {
        Some(data) => Bytes::from(data),
        None => {
            let recv_first = timeout(Duration::from_secs(10), async {
                while let Some(Ok(msg)) = ws_rx.next().await {
                    match msg {
                        Message::Binary(b) => return Some(b),
                        Message::Close(_) => return None,
                        _ => {}
                    }
                }
                None
            })
            .await;

            match recv_first {
                Ok(Some(b)) => b,
                _ => {
                    let _ = ws_tx.close().await;
                    return;
                }
            }
        }
    };

    let (target_ip, port, initial_payload) = {
        let Some((host, port, payload)) = parse_vless_header(&first_data, &state.uuid_bytes) else {
            let _ = ws_tx.close().await;
            return;
        };

        let ip = match host {
            TargetHost::Ipv4(ip) => ip,
            TargetHost::Domain(domain) => match resolve_ipv4(&state, domain).await {
                Some(ip) => ip,
                None => {
                    let _ = ws_tx.close().await;
                    return;
                }
            },
        };

        (ip, port, payload.to_vec())
    };
    // 解析完成后立即释放首包内存
    drop(first_data);

    let target_addr = SocketAddr::V4(SocketAddrV4::new(target_ip, port));
    let Ok(Ok(stream)) = timeout(Duration::from_secs(10), TcpStream::connect(target_addr)).await
    else {
        let _ = ws_tx.close().await;
        return;
    };
    let _ = stream.set_nodelay(true);

    let (mut tcp_rx, mut tcp_tx) = stream.into_split();

    if !initial_payload.is_empty() && tcp_tx.write_all(&initial_payload).await.is_err() {
        let _ = ws_tx.close().await;
        return;
    }
    drop(initial_payload);

    let ws_to_tcp = async {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => {
                    if tcp_tx.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = tcp_tx.shutdown().await;
    };

    let tcp_to_ws = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        let mut first_chunk = true;

        loop {
            let read_res = if first_chunk {
                // 预留前 2 字节写入 VLESS 响应头 [0x00, 0x00]，与首包下行数据合并发送
                buf[0] = 0;
                buf[1] = 0;
                tcp_rx.read(&mut buf[2..]).await
            } else {
                tcp_rx.read(&mut buf).await
            };

            match read_res {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let slice = if first_chunk {
                        first_chunk = false;
                        &buf[..n + 2]
                    } else {
                        &buf[..n]
                    };

                    if ws_tx
                        .send(Message::Binary(Bytes::copy_from_slice(slice)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    };

    tokio::select! {
        _ = ws_to_tcp => {}
        _ = tcp_to_ws => {}
    }
}

async fn sub_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain")],
        state.sub_response.clone(),
    )
}

async fn forbidden_handler() -> impl IntoResponse {
    (
        StatusCode::FORBIDDEN,
        [("content-type", "text/plain")],
        "403 Forbidden",
    )
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let uuid = env_non_empty("UUID")
        .unwrap_or_else(|| "7bd180e8-1142-4387-93f5-03e8d750a896".to_string());
    let domain = env_non_empty("DOMAIN").unwrap_or_else(|| "cf.877774.xyz".to_string());
    let port: u16 = env_non_empty("SERVER_PORT")
        .or_else(|| env_non_empty("PORT"))
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);

    let sub_path = env_non_empty("SUB_PATH")
        .unwrap_or_else(|| uuid[uuid.len().saturating_sub(12)..].to_string())
        .trim_start_matches('/')
        .to_string();
    let ws_path = env_non_empty("WSPATH")
        .unwrap_or_else(|| uuid[..uuid.len().min(8)].to_string())
        .trim_start_matches('/')
        .to_string();

    let max_conn: usize = env_non_empty("MAX_CONN")
        .and_then(|v| v.parse().ok())
        .unwrap_or(128);
    let max_msg_size: usize = env_non_empty("MAX_MSG_SIZE")
        .and_then(|v| v.parse().ok())
        .unwrap_or(262144);

    let uuid_bytes = parse_uuid(&uuid);

    let tls = if domain != "127.0.0.1" { "tls" } else { "none" };
    let sub_port = if tls == "tls" { 443 } else { port };
    let vless_uri = format!(
        "vless://{uuid}@{domain}:{sub_port}?encryption=none&security={tls}&sni={domain}&fp=chrome&type=ws&host={domain}&path=%2F{ws_path}#Node"
    );
    let sub_response = Bytes::from(format!("{}\n", STANDARD.encode(vless_uri.as_bytes())));

    let state = Arc::new(AppState {
        uuid_bytes,
        sub_response,
        max_msg_size,
        conn_limit: Arc::new(Semaphore::new(max_conn)),
        dns_cache: Mutex::new(HashMap::new()),
    });

    let app = Router::new()
        .route(&format!("/{sub_path}"), get(sub_handler))
        .route(&format!("/{ws_path}"), get(ws_handler))
        .fallback(forbidden_handler)
        .with_state(state);

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    let listener = TcpListener::bind(addr)
        .await
        .expect("Failed to bind IPv4 TCP listener");

    axum::serve(listener, app).await.expect("Server error");
}
