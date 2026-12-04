//! The loopback HTTP/1.1 transport (ARCHITECTURE §4.13).
//!
//! One request per connection, `Connection: close`, a bounded head, a bounded
//! body, and a deadline per request. That is the whole protocol surface this
//! endpoint needs: MCP's streamable-HTTP transport is JSON-RPC over POST, and
//! refusing keep-alive removes the class of bugs that comes with reusing a
//! connection (request smuggling, stale auth, half-closed pipes) for no benefit
//! on a loopback socket.
//!
//! Three guards stand between a browser page and the workbench:
//!
//! - **Loopback bind.** [`accept_loop`] only ever runs on the listener
//!   [`McpServer::start`](super::McpServer::start) bound to `127.0.0.1`.
//! - **Origin allowlist.** A request that carries an `Origin` must carry a loopback
//!   one, which is what stops DNS rebinding from a page the user is visiting.
//! - **Bearer token.** Compared byte by byte without an early exit, so a wrong
//!   token cannot be recovered one prefix at a time.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::events::LogLevel;

use super::protocol::{self, RpcOutcome};
use super::{Shared, ENDPOINT_PATH, SOURCE};

/// Largest request head accepted, including the blank line that ends it.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest request body accepted. Two 2 MiB scripts plus JSON overhead fit.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Longest one request may take, from first byte to last byte written.
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);

/// How much is read from the socket at a time.
const READ_CHUNK: usize = 2 * 1024;

/// How many header lines one request may carry.
const MAX_HEADERS: usize = 100;

/// The header every response carries, so a client never reuses the connection.
const CONNECTION_CLOSE: &str = "close";

/// Accepts connections until the task is cancelled.
///
/// Each connection is served on its own task, so cancelling this loop stops new
/// requests without aborting a tool call a client is already waiting on.
pub(crate) async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let shared = Arc::clone(&shared);
                tokio::spawn(async move { serve(stream, shared).await });
            }
            Err(error) => {
                // An accept failure is transient (a file-descriptor storm, a
                // connection reset between poll and accept): back off instead of
                // spinning, and never take the listener down with it.
                shared.deps().diagnostics.logs().push(
                    LogLevel::Warn,
                    SOURCE,
                    &format!("mcp accept failed: {error}"),
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Serves exactly one request and closes the connection.
async fn serve(stream: TcpStream, shared: Arc<Shared>) {
    // The deadline covers read and write: a client that stalls mid-body cannot
    // hold a task open, and a client that stops reading cannot either.
    let _ = tokio::time::timeout(REQUEST_DEADLINE, serve_inner(stream, shared)).await;
}

async fn serve_inner(mut stream: TcpStream, shared: Arc<Shared>) {
    // Nagle would add latency to a request/response exchange that is one write.
    let _ = stream.set_nodelay(true);

    let request = match read_request(&mut stream).await {
        Ok(request) => request,
        Err(failure) => {
            let _ = write_response(&mut stream, failure.into_response()).await;
            return;
        }
    };

    let response = route(&shared, &request).await;
    let _ = write_response(&mut stream, response).await;
}

/// One parsed request.
struct Request {
    /// Upper-cased method, so routing never depends on client casing.
    method: String,
    /// Path only: a query string or fragment is not part of this contract.
    path: String,
    /// Headers, names lower-cased, in arrival order.
    headers: Vec<(String, String)>,
    /// Body bytes, exactly `Content-Length` of them.
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Why a request was refused before routing.
enum ReadError {
    /// The peer closed the connection without sending a request.
    Closed,
    /// The head exceeded [`MAX_HEADER_BYTES`].
    HeadTooLarge,
    /// The declared body exceeded [`MAX_BODY_BYTES`].
    BodyTooLarge,
    /// Anything malformed: an unparseable head, a chunked body, a truncated read.
    Malformed(&'static str),
    /// The socket failed mid-request.
    Io,
}

impl ReadError {
    fn into_response(self) -> Response {
        match self {
            Self::Closed => Response::empty(400, "Bad Request"),
            Self::HeadTooLarge => Response::json(
                431,
                "Request Header Fields Too Large",
                &json!({"error": "the request head exceeds 16 KiB"}),
            ),
            Self::BodyTooLarge => Response::json(
                413,
                "Payload Too Large",
                &json!({"error": "the request body exceeds 4 MiB"}),
            ),
            Self::Malformed(message) => {
                Response::json(400, "Bad Request", &json!({"error": message}))
            }
            Self::Io => Response::json(
                400,
                "Bad Request",
                &json!({"error": "the request could not be read"}),
            ),
        }
    }
}

/// Reads one HTTP/1.1 request, refusing anything outside the size budget.
async fn read_request(stream: &mut TcpStream) -> Result<Request, ReadError> {
    let mut buffer: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut chunk = [0u8; READ_CHUNK];

    let head_end = loop {
        if let Some(end) = find(&buffer, b"\r\n\r\n") {
            break end + 4;
        }
        if let Some(end) = find(&buffer, b"\n\n") {
            break end + 2;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(ReadError::HeadTooLarge);
        }

        let read = stream.read(&mut chunk).await.map_err(|_| ReadError::Io)?;
        if read == 0 {
            return Err(if buffer.is_empty() {
                ReadError::Closed
            } else {
                ReadError::Malformed("the request head ended early")
            });
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let head = std::str::from_utf8(&buffer[..head_end])
        .map_err(|_| ReadError::Malformed("the request head is not UTF-8"))?;
    let mut lines = head.lines();

    let request_line = lines
        .next()
        .ok_or(ReadError::Malformed("the request line is missing"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ReadError::Malformed("the method is missing"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or(ReadError::Malformed("the request target is missing"))?;
    let version = parts
        .next()
        .ok_or(ReadError::Malformed("the HTTP version is missing"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ReadError::Malformed("only HTTP/1.x is served"));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ReadError::HeadTooLarge);
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(ReadError::Malformed("a header line has no colon"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }

    if headers.iter().any(|(name, _)| name == "transfer-encoding") {
        // Nothing this endpoint serves needs a streamed body, and a chunked
        // decoder is a smuggling surface for no gain.
        return Err(ReadError::Malformed(
            "chunked request bodies are not accepted",
        ));
    }

    let declared = match headers.iter().find(|(name, _)| name == "content-length") {
        Some((_, value)) => value
            .parse::<usize>()
            .map_err(|_| ReadError::Malformed("Content-Length is not a number"))?,
        None => 0,
    };
    if declared > MAX_BODY_BYTES {
        return Err(ReadError::BodyTooLarge);
    }

    let mut body = buffer.get(head_end..).unwrap_or_default().to_vec();
    body.truncate(declared);
    while body.len() < declared {
        let read = stream.read(&mut chunk).await.map_err(|_| ReadError::Io)?;
        if read == 0 {
            return Err(ReadError::Malformed("the request body ended early"));
        }
        let remaining = declared.saturating_sub(body.len());
        body.extend_from_slice(&chunk[..read.min(remaining)]);
    }

    let path = target.split(['?', '#']).next().unwrap_or(target).to_owned();

    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}

/// Sends a request to the one handler that answers it.
async fn route(shared: &Shared, request: &Request) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/health") => {
            let version = shared.deps().app_version.as_str();
            Response::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "name": "frida-gui-helper",
                    "version": version,
                    "protocol": "mcp",
                }),
            )
        }
        ("OPTIONS", ENDPOINT_PATH) => cors_preflight(request),
        ("POST", ENDPOINT_PATH) => post(shared, request).await,
        // Streamable HTTP 2025-03-26 lists GET as the SSE stream. This server
        // offers no stream, and 405 with `Allow` is the documented answer.
        ("GET", ENDPOINT_PATH) => {
            Response::empty(405, "Method Not Allowed").with_header("Allow", "POST, OPTIONS")
        }
        _ => Response::json(404, "Not Found", &json!({"error": "not found"})),
    }
}

/// Answers the CORS preflight a browser-based client sends.
fn cors_preflight(request: &Request) -> Response {
    let Some(origin) = request.header("origin") else {
        return Response::empty(204, "No Content");
    };

    if !origin_allowed(origin) {
        return Response::json(
            403,
            "Forbidden",
            &json!({"error": "only loopback origins may call this endpoint"}),
        );
    }

    Response::empty(204, "No Content")
        .with_header("Access-Control-Allow-Origin", origin)
        .with_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        .with_header(
            "Access-Control-Allow-Headers",
            "authorization, content-type, mcp-protocol-version",
        )
        .with_header("Access-Control-Max-Age", "600")
        .with_header("Vary", "Origin")
}

/// Validates, then dispatches, a JSON-RPC request.
async fn post(shared: &Shared, request: &Request) -> Response {
    if let Some(origin) = request.header("origin") {
        if !origin_allowed(origin) {
            // DNS rebinding: a page the user is merely visiting can reach
            // 127.0.0.1, so the Origin header is the only thing that tells this
            // request apart from the workbench's own UI.
            return Response::json(
                403,
                "Forbidden",
                &json!({"error": "origin_not_allowed", "message": "only loopback origins may call this endpoint"}),
            );
        }
    }

    let auth = shared.auth();
    if auth.require_auth && !bearer_matches(request.header("authorization"), &auth.token) {
        return Response::json(
            401,
            "Unauthorized",
            &json!({
                "error": "unauthorized",
                "message": "present the built-in MCP server token as `Authorization: Bearer <token>`",
            }),
        )
        .with_header("WWW-Authenticate", "Bearer realm=\"frida-gui-helper\"");
    }

    if request.body.is_empty() {
        return Response::json(400, "Bad Request", &json!({"error": "empty request body"}));
    }

    let payload: Value = match serde_json::from_slice(&request.body) {
        Ok(payload) => payload,
        // The transport succeeded and the message did not parse: that is a
        // JSON-RPC error, answered with 200 like every other JSON-RPC error.
        Err(error) => {
            return Response::json(
                200,
                "OK",
                &protocol::error_response(
                    Value::Null,
                    protocol::PARSE_ERROR,
                    &format!("the request body is not JSON: {error}"),
                ),
            )
        }
    };

    let response = match protocol::handle(shared, &payload).await {
        RpcOutcome::Reply(reply) => Response::json(200, "OK", &reply),
        RpcOutcome::Batch(replies) => Response::json(200, "OK", &Value::Array(replies)),
        // A notification has no reply by definition; 202 says "received, no body".
        RpcOutcome::Accepted => Response::empty(202, "Accepted"),
    };

    match request.header("origin") {
        Some(origin) if origin_allowed(origin) => response
            .with_header("Access-Control-Allow-Origin", origin)
            .with_header("Vary", "Origin"),
        _ => response,
    }
}

/// Whether a browser origin names this machine.
///
/// The port is not compared: the workbench UI runs on a Tauri origin or a dev
/// server port, and both are this machine. Anything else — including a hostname
/// that merely starts with `localhost` — is refused.
pub(crate) fn origin_allowed(origin: &str) -> bool {
    let origin = origin.trim().to_ascii_lowercase();

    [
        "http://127.0.0.1",
        "https://127.0.0.1",
        "http://localhost",
        "https://localhost",
        "tauri://localhost",
    ]
    .iter()
    .any(|prefix| match origin.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with(':'),
        None => false,
    })
}

/// Whether `header` is `Bearer <token>`, compared without an early exit.
fn bearer_matches(header: Option<&str>, token: &str) -> bool {
    let Some(header) = header else {
        return false;
    };
    let Some((scheme, presented)) = header.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }

    constant_time_eq(presented.trim().as_bytes(), token.as_bytes())
}

/// Byte-wise comparison whose duration does not depend on where the first
/// difference is.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }

    difference == 0
}

/// One response, already serialised.
struct Response {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Response {
    fn json(status: u16, reason: &'static str, body: &Value) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json",
            headers: Vec::new(),
            // A value that cannot be encoded is not worth a second failure path:
            // serialising a `Value` cannot fail in practice.
            body: serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            content_type: "text/plain",
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));

        self
    }
}

/// Writes one response head and body, then lets the caller drop the socket.
async fn write_response(stream: &mut TcpStream, response: Response) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {CONNECTION_CLOSE}\r\nCache-Control: no-store\r\n",
        response.status,
        response.reason,
        response.content_type,
        response.body.len(),
    );
    for (name, value) in &response.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).await?;
    if !response.body.is_empty() {
        stream.write_all(&response.body).await?;
    }
    stream.flush().await
}

/// Index of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }

    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
