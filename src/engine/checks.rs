//! Protocol checks a server should pass, run over raw HTTP.
//!
//! These are deliberately not client calls: each one asserts a
//! transport-level rule of the MCP 2026-07-28 Streamable HTTP transport
//! that the client would otherwise paper over, so they build their own
//! requests and read the raw response.
//!
//! Scope is honest: this is the portable subset, not the full upstream
//! conformance suite. `mcpg-inspector check` says which checks ran.

use mcpg_mcp_wire::v_2026_07_28::wire::SUPPORTED_PROTOCOL_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// `clientInfo.name` of the checks' own requests. A full `_meta` keeps a
/// server that insists on it answering on the rule a check exercises.
const CLIENT_NAME: &str = "mcpg-inspector-checks";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Pass,
    Fail,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub description: String,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Deserializable because an attached TUI reads a report back off the API
/// rather than running the checks itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckReport {
    pub protocol_version: String,
    pub passed: usize,
    pub failed: usize,
    pub checks: Vec<CheckResult>,
}

/// Run the portable check suite against an MCP endpoint.
/// `allow_private` comes from the target's own spec. The checks run after a
/// successful connect, but that connect pinned its address inside its own
/// client — a fresh one here would resolve the name again, which is the window
/// a rebinding record is aiming for.
pub async fn run(url: &str, allow_private: bool) -> Result<CheckReport, String> {
    let client = mcpg_mcp_client::auth::guarded_client(
        url,
        mcpg_mcp_client::auth::DiscoveryPolicy {
            allow_private,
            allow_insecure_http: url.starts_with("http://"),
        },
        std::time::Duration::from_secs(15),
    )
    .await?;
    let mut checks = Vec::new();

    for check in CHECKS {
        let (outcome, detail) = (check.run)(&client, url).await;
        checks.push(CheckResult {
            id: check.id.to_owned(),
            description: check.description.to_owned(),
            outcome,
            detail,
        });
    }

    Ok(CheckReport {
        protocol_version: SUPPORTED_PROTOCOL_VERSION.to_owned(),
        passed: checks.iter().filter(|c| c.outcome == Outcome::Pass).count(),
        failed: checks.iter().filter(|c| c.outcome == Outcome::Fail).count(),
        checks,
    })
}

type CheckFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = (Outcome, Option<String>)> + Send>>;

struct Check {
    id: &'static str,
    description: &'static str,
    run: fn(&reqwest::Client, &str) -> CheckFuture,
}

const CHECKS: &[Check] = &[
    Check {
        id: "batch-rejected",
        description: "a JSON-RPC batch is rejected",
        run: |client, url| {
            // A REAL batch. `[]` is a degenerate case a server may
            // legitimately treat as an empty request set; the rule
            // being checked is about a batch carrying requests.
            let request = post(client, url).body(
                json!([{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}]).to_string(),
            );
            Box::pin(async move {
                match request.send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        // Rejected is rejected. A 4xx and a 200
                        // carrying JSON-RPC -32600 are both refusals —
                        // insisting on the status code alone would fail
                        // a conformant server for choosing the other.
                        if status.is_client_error() || jsonrpc_error_code(&body) == Some(-32600) {
                            (Outcome::Pass, None)
                        } else {
                            (
                                Outcome::Fail,
                                Some(format!(
                                    "batch accepted: HTTP {status} with {}",
                                    truncate(&body)
                                )),
                            )
                        }
                    }
                    Err(e) => (Outcome::Fail, Some(e.to_string())),
                }
            })
        },
    },
    Check {
        id: "unknown-method",
        description: "an unknown method answers with JSON-RPC -32601",
        run: |client, url| {
            let request = post(client, url)
                .header("mcp-method", "definitely/not-a-method")
                .body(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "definitely/not-a-method",
                        "params": { "_meta": super::request_meta(CLIENT_NAME) },
                    })
                    .to_string(),
                );
            Box::pin(async move {
                match request.send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        let code = jsonrpc_error_code(&body);
                        // The HTTP status may be 404 or 200; the rule
                        // is the -32601 in the body.
                        if code == Some(-32601) {
                            (Outcome::Pass, None)
                        } else {
                            (
                                Outcome::Fail,
                                Some(format!(
                                    "expected -32601, got HTTP {status} with {}",
                                    truncate(&body)
                                )),
                            )
                        }
                    }
                    Err(e) => (Outcome::Fail, Some(e.to_string())),
                }
            })
        },
    },
    Check {
        id: "protocol-version-header-required",
        description: "a bad MCP-Protocol-Version header is refused (2026-07-28 §-32020)",
        run: |client, url| {
            let request = client
                .post(url)
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "1999-01-01")
                .header("mcp-method", "tools/list")
                .body(
                    json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
                );
            Box::pin(async move {
                match request.send().await {
                    Ok(resp) if resp.status().is_client_error() => (Outcome::Pass, None),
                    Ok(resp) => (
                        Outcome::Fail,
                        Some(format!(
                            "expected a 4xx for an unsupported version, got HTTP {}",
                            resp.status()
                        )),
                    ),
                    Err(e) => (Outcome::Fail, Some(e.to_string())),
                }
            })
        },
    },
    Check {
        id: "malformed-json",
        description: "a malformed body answers with JSON-RPC -32700 or a 4xx",
        run: |client, url| {
            let request = post(client, url).body("{not json");
            Box::pin(async move {
                match request.send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        if status.is_client_error() || jsonrpc_error_code(&body) == Some(-32700) {
                            (Outcome::Pass, None)
                        } else {
                            (
                                Outcome::Fail,
                                Some(format!("expected a parse error, got HTTP {status}")),
                            )
                        }
                    }
                    Err(e) => (Outcome::Fail, Some(e.to_string())),
                }
            })
        },
    },
    Check {
        id: "server-card",
        description: "a Server Card, when served, follows the v1 card schema (SEP-2127)",
        run: |client, url| {
            let request = client
                .get(format!("{}/server-card", url.trim_end_matches('/')))
                .header("accept", SERVER_CARD_MEDIA_TYPE);
            Box::pin(async move {
                match request.send().await {
                    // A card is optional: a server without one passes.
                    Ok(resp) if matches!(resp.status().as_u16(), 404 | 405) => (
                        Outcome::Pass,
                        Some("no Server Card served (optional)".to_owned()),
                    ),
                    Ok(resp) if resp.status().is_success() => {
                        let header = |name: &str| {
                            resp.headers()
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned)
                        };
                        let content_type = header("content-type");
                        let cors = header("access-control-allow-origin");
                        let body = resp.text().await.unwrap_or_default();
                        let problems =
                            server_card_problems(content_type.as_deref(), cors.as_deref(), &body);
                        if problems.is_empty() {
                            (Outcome::Pass, None)
                        } else {
                            (Outcome::Fail, Some(problems.join("; ")))
                        }
                    }
                    Ok(resp) => (
                        Outcome::Fail,
                        Some(format!(
                            "expected a card or a 404, got HTTP {}",
                            resp.status()
                        )),
                    ),
                    Err(e) => (Outcome::Fail, Some(e.to_string())),
                }
            })
        },
    },
];

/// The media type of a Server Card.
const SERVER_CARD_MEDIA_TYPE: &str = "application/mcp-server-card+json";
/// The `$schema` of a v1 Server Card.
const SERVER_CARD_SCHEMA: &str =
    "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json";

/// What a served Server Card gets wrong: its media type, its CORS header,
/// and the required members and formats of the v1 card schema.
fn server_card_problems(
    content_type: Option<&str>,
    allow_origin: Option<&str>,
    body: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    if !content_type.is_some_and(|t| t.trim_start().starts_with(SERVER_CARD_MEDIA_TYPE)) {
        problems.push(format!(
            "Content-Type is {}, not {SERVER_CARD_MEDIA_TYPE}",
            content_type.unwrap_or("absent")
        ));
    }
    if allow_origin.is_none() {
        problems.push("no Access-Control-Allow-Origin header".to_owned());
    }
    let card: Value = match serde_json::from_str(body) {
        Ok(card @ Value::Object(_)) => card,
        _ => {
            problems.push("the body is not a JSON object".to_owned());
            return problems;
        }
    };
    if card["$schema"] != SERVER_CARD_SCHEMA {
        problems.push(format!("$schema is not {SERVER_CARD_SCHEMA}"));
    }
    let name_ok = card["name"].as_str().is_some_and(|name| {
        name.split_once('/').is_some_and(|(namespace, server)| {
            (3..=200).contains(&name.len())
                && !namespace.is_empty()
                && !server.is_empty()
                && namespace
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                && server
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    });
    if !name_ok {
        problems.push("name is not a namespace/name of 3 to 200 characters".to_owned());
    }
    let text_ok = |v: &Value, required: bool| match v.as_str() {
        Some(t) => (1..=100).contains(&t.chars().count()),
        None => !required && v.is_null(),
    };
    if !text_ok(&card["description"], true) {
        problems.push("description is not 1 to 100 characters".to_owned());
    }
    if !text_ok(&card["title"], false) {
        problems.push("title is not 1 to 100 characters".to_owned());
    }
    if !card["version"]
        .as_str()
        .is_some_and(|v| !v.is_empty() && v.len() <= 255)
    {
        problems.push("version is not a string of at most 255 characters".to_owned());
    }
    match &card["remotes"] {
        Value::Null => {}
        Value::Array(remotes) => {
            for (i, remote) in remotes.iter().enumerate() {
                if !matches!(remote["type"].as_str(), Some("sse" | "streamable-http")) {
                    problems.push(format!("remotes[{i}].type is not sse or streamable-http"));
                }
                if !remote["url"].as_str().is_some_and(|u| {
                    u.starts_with("https://") || u.starts_with("http://") || u.starts_with('{')
                }) {
                    problems.push(format!("remotes[{i}].url is not a URL"));
                }
            }
        }
        _ => problems.push("remotes is not an array".to_owned()),
    }
    problems
}

fn post(client: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
    client
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", SUPPORTED_PROTOCOL_VERSION)
}

/// The JSON-RPC error code in a body, whether it arrived as a plain
/// object or as SSE `data:` frames.
fn jsonrpc_error_code(body: &str) -> Option<i64> {
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        return value.get("error")?.get("code")?.as_i64();
    }
    for line in body.lines() {
        let Some(data) = line.trim_start().strip_prefix("data:") else {
            continue;
        };
        if let Ok(value) = serde_json::from_str::<Value>(data.trim())
            && let Some(code) = value
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64)
        {
            return Some(code);
        }
    }
    None
}

fn truncate(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.len() <= 160 {
        return trimmed.to_owned();
    }
    format!("{}…", &trimmed[..160])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_read_from_plain_and_sse_bodies() {
        assert_eq!(
            jsonrpc_error_code(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601}}"#),
            Some(-32601)
        );
        assert_eq!(
            jsonrpc_error_code(
                "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32700}}\n\n"
            ),
            Some(-32700)
        );
        assert_eq!(jsonrpc_error_code(r#"{"result":{}}"#), None);
        assert_eq!(jsonrpc_error_code("not json at all"), None);
    }

    #[test]
    fn a_server_card_is_held_to_the_v1_card_schema() {
        let good = json!({
            "$schema": SERVER_CARD_SCHEMA,
            "name": "com.example/weather",
            "version": "1.0.0",
            "description": "Weather forecasts",
            "remotes": [{"type": "streamable-http", "url": "https://example.com/mcp"}],
        })
        .to_string();
        assert!(server_card_problems(Some(SERVER_CARD_MEDIA_TYPE), Some("*"), &good).is_empty());

        let problems = server_card_problems(Some("application/json"), None, &good);
        assert_eq!(problems.len(), 2, "{problems:?}");

        let bad = json!({
            "$schema": "https://example.com/other.json",
            "name": "weather",
            "version": "",
            "description": "",
            "title": "",
            "remotes": [{"type": "stdio", "url": "file:///x"}],
        })
        .to_string();
        let problems = server_card_problems(Some(SERVER_CARD_MEDIA_TYPE), Some("*"), &bad);
        assert_eq!(problems.len(), 7, "{problems:?}");

        assert_eq!(
            server_card_problems(Some(SERVER_CARD_MEDIA_TYPE), Some("*"), "[]"),
            vec!["the body is not a JSON object".to_owned()]
        );
    }

    /// The suite runs after a successful connect, but it builds its own
    /// client — so the connect's address pin does not cover it, and the guard
    /// has to be re-applied here or a rebinding record gets a second chance.
    #[tokio::test]
    async fn the_suite_will_not_probe_a_private_address_when_the_target_forbids_it() {
        let refused = run("http://127.0.0.1:9/mcp", false)
            .await
            .expect_err("a loopback probe must be refused when allow_private is false");
        assert!(
            refused.contains("private") || refused.contains("loopback"),
            "the refusal should name the reason: {refused}"
        );
    }

    #[test]
    fn check_requests_name_the_revision_they_speak() {
        let meta = super::super::request_meta(CLIENT_NAME);
        assert_eq!(
            meta["io.modelcontextprotocol/protocolVersion"],
            SUPPORTED_PROTOCOL_VERSION
        );
        assert_eq!(
            meta["io.modelcontextprotocol/clientInfo"]["name"],
            CLIENT_NAME
        );
        assert!(meta["io.modelcontextprotocol/clientCapabilities"].is_object());
    }

    #[test]
    fn every_check_has_a_unique_id() {
        let mut seen = std::collections::BTreeSet::new();
        for check in CHECKS {
            assert!(seen.insert(check.id), "duplicate check id {}", check.id);
        }
    }

    #[test]
    fn truncate_keeps_short_bodies_whole() {
        assert_eq!(truncate("  short  "), "short");
        assert!(truncate(&"x".repeat(500)).ends_with('…'));
    }
}
