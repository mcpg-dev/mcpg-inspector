//! Hosted-mode authentication and per-user isolation.
//!
//! The local inspector serves one operator on loopback behind a per-boot
//! token. A hosted instance serves strangers who do not know each other, so
//! two things change:
//!
//! - **Who you are** comes from an OIDC provider rather than from possessing
//!   a token printed on someone's terminal. The SPA gets a login redirect and
//!   an `HttpOnly` cookie; an API client presents the IdP's access token as a
//!   bearer, verified against the IdP's JWKS.
//! - **What you can see** is scoped to you. Each authenticated subject gets
//!   its own [`Engine`], so targets — and the credentials attached to them —
//!   never appear in another user's list. Nothing is persisted: sessions live
//!   in memory and die with the process, which is the property that keeps
//!   this deployment free of a database, of tenant-scoped rows, and of a
//!   secret at rest.
//!
//! A **visitor** is the one caller in between: no account, but a workspace
//! of their own. It exists for a platform that points its gateways at this
//! instance — the operator lists the URL forms those gateways take
//! ([`super::visitor`]), and a caller who brings a matching URL gets a
//! private, short-lived workspace holding it. Nothing else changes: the
//! shared workspace stays read-only, and any other URL still needs an
//! account.
//!
//! The OIDC client is `mcpg-cli-core`'s, the same one the control plane and
//! `mcpg login` use, so a token this accepts is a token those accept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use mcpg_cli_core::oidc::{OidcClient, PkcePair, random_state};

use crate::engine::registry::{Engine, Mode};

/// How long an unfinished login may sit before its PKCE verifier is dropped.
const PENDING_TTL: Duration = Duration::from_secs(10 * 60);
/// How long a session survives without a request.
const SESSION_IDLE_TTL: Duration = Duration::from_secs(12 * 3600);
/// A visitor's workspace is one visit long: it is created by a link and
/// nothing outlives the tab, so an idle one is dropped long before a signed-in
/// session would be.
const VISITOR_IDLE_TTL: Duration = Duration::from_secs(30 * 60);
/// Cookie carrying the session id.
pub const SESSION_COOKIE: &str = "mcpg_inspector_session";

/// One caller and the workspace that belongs to them.
pub struct UserSession {
    pub id: String,
    /// OIDC `sub` for a signed-in user — stable for the user at this issuer,
    /// and the identity everything else keys on. `None` for a visitor, who
    /// has no account and whose workspace admits only operator-listed URLs.
    pub subject: Option<String>,
    pub email: Option<String>,
    pub engine: Arc<Engine>,
    pub created: Instant,
    last_seen: Mutex<Instant>,
}

impl UserSession {
    pub fn is_visitor(&self) -> bool {
        self.subject.is_none()
    }

    fn touch(&self) {
        *self.last_seen.lock().expect("last_seen lock") = Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last_seen.lock().expect("last_seen lock").elapsed()
    }

    fn idle_ttl(&self) -> Duration {
        if self.is_visitor() {
            VISITOR_IDLE_TTL
        } else {
            SESSION_IDLE_TTL
        }
    }

    fn expired(&self) -> bool {
        self.idle_for() > self.idle_ttl()
    }
}

/// A login in flight: the PKCE verifier the callback will need, held under
/// the `state` value the provider will echo back.
struct Pending {
    pkce: PkcePair,
    created: Instant,
    /// Where to send the browser once the exchange succeeds. Same-origin
    /// path only — never an absolute URL, or the login becomes an open
    /// redirect.
    next: String,
}

pub struct HostedAuth {
    client: OidcClient,
    /// Public URL this instance is reached at, e.g.
    /// `https://inspector.mcpg.cloud` or `https://mcpg.cloud/inspector`. The
    /// redirect URI, the base path and the cookie's `Secure` attribute all
    /// derive from it.
    public_url: String,
    /// The path part of `public_url` without a trailing `/` (`""` at the
    /// root). Every route, the cookie and every redirect live under it.
    base_path: String,
    sessions: RwLock<HashMap<String, Arc<UserSession>>>,
    pending: Mutex<HashMap<String, Pending>>,
    frame_buffer: usize,
    max_sessions: usize,
    max_targets: usize,
    /// URL forms a visitor may inspect without an account. Empty — the
    /// default — means there are no visitors, only anonymous readers.
    visitor_patterns: Vec<super::visitor::UrlPattern>,
    /// Concurrent visitor workspaces; counted apart from signed-in sessions
    /// so strangers arriving from links cannot exhaust the capacity that
    /// users sign in for.
    max_visitors: usize,
}

/// Why a login could not be completed. The wording is what a stranger sees,
/// so it says what happened without describing the internals.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    UnknownState,
    Exchange(String),
    Capacity,
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownState => write!(
                f,
                "this sign-in link is no longer valid — start again from the home page"
            ),
            Self::Exchange(detail) => write!(f, "sign-in failed: {detail}"),
            Self::Capacity => write!(f, "the service is at capacity — try again in a few minutes"),
        }
    }
}

impl HostedAuth {
    pub fn new(
        issuer: url::Url,
        client_id: String,
        client_secret: Option<String>,
        public_url: String,
        frame_buffer: usize,
        max_sessions: usize,
        max_targets: usize,
    ) -> Self {
        let public_url = public_url.trim_end_matches('/').to_owned();
        let redirect_uri = format!("{public_url}/auth/callback");
        let base_path = base_path_of(&public_url);
        Self {
            client: OidcClient::new(issuer, client_id, client_secret, redirect_uri),
            public_url,
            base_path,
            sessions: RwLock::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            frame_buffer,
            max_sessions,
            max_targets,
            visitor_patterns: Vec::new(),
            max_visitors: 0,
        }
    }

    /// Admit visitors: a caller without an account who brings a URL matching
    /// one of `patterns` gets a private workspace holding it. `max_visitors`
    /// caps those workspaces (0 = unlimited).
    pub fn with_visitor_targets(
        mut self,
        patterns: Vec<super::visitor::UrlPattern>,
        max_visitors: usize,
    ) -> Self {
        self.visitor_patterns = patterns;
        self.max_visitors = max_visitors;
        self
    }

    /// The spec a visitor may register for `spec`'s URL, if the operator
    /// listed its form. `None` is the ordinary refusal: sign in.
    pub fn visitor_target(
        &self,
        spec: &crate::engine::target::TargetSpec,
    ) -> Option<crate::engine::target::TargetSpec> {
        super::visitor::admitted(spec, &self.visitor_patterns)
    }

    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    /// The path this instance is served under, `""` at the root.
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// `scheme://host[:port]` of the public URL: what a browser sends as
    /// `Origin`, which never carries a path.
    pub fn origin(&self) -> String {
        match url::Url::parse(&self.public_url) {
            Ok(u) => u.origin().ascii_serialization(),
            Err(_) => self.public_url.clone(),
        }
    }

    /// The page a browser lands on when no other destination applies, and
    /// the cookie's `Path` (which also matches every path beneath it).
    pub fn home(&self) -> String {
        if self.base_path.is_empty() {
            "/".to_owned()
        } else {
            self.base_path.clone()
        }
    }

    /// `Secure` is set for an https origin and omitted otherwise, because a
    /// browser silently drops a `Secure` cookie on plain http and the
    /// session would appear to succeed and then not exist.
    fn cookie_secure(&self) -> bool {
        self.public_url.starts_with("https://")
    }

    /// Begin a login: mint PKCE + state, remember them, and return the URL
    /// to send the browser to.
    pub async fn begin(&self, next: &str) -> Result<String, LoginError> {
        self.sweep();
        let pkce = PkcePair::generate();
        let state = random_state();
        let url = self
            .client
            .authorize_url(&pkce, &state, &["openid", "email", "profile"])
            .await
            .map_err(|e| LoginError::Exchange(e.to_string()))?;
        self.pending.lock().expect("pending lock").insert(
            state,
            Pending {
                pkce,
                created: Instant::now(),
                next: safe_next(next).unwrap_or_else(|| self.home()),
            },
        );
        Ok(url.to_string())
    }

    /// Finish a login. Returns the new session and where to send the browser.
    ///
    /// The `state` lookup is a take, not a read: a code may be redeemed once,
    /// and a replayed callback must find nothing.
    pub async fn complete(
        &self,
        code: &str,
        state: &str,
    ) -> Result<(Arc<UserSession>, String), LoginError> {
        let pending = self
            .pending
            .lock()
            .expect("pending lock")
            .remove(state)
            .ok_or(LoginError::UnknownState)?;
        if pending.created.elapsed() > PENDING_TTL {
            return Err(LoginError::UnknownState);
        }

        let tokens = self
            .client
            .exchange_code(code, &pending.pkce.verifier)
            .await
            .map_err(|e| LoginError::Exchange(e.to_string()))?;
        // Verified, not merely decoded: the id_token is checked against the
        // issuer's JWKS before any of its claims becomes an identity.
        let claims = self
            .client
            .verify_id_token(&tokens.id_token)
            .await
            .map_err(|e| LoginError::Exchange(e.to_string()))?;

        let session = self.open_session(claims.sub.clone(), Some(claims.resolved_email()))?;
        Ok((session, pending.next))
    }

    /// Create (or reuse) the session for a subject.
    ///
    /// One session per subject: signing in twice from two browsers shares a
    /// workspace rather than silently doubling a user's quota.
    fn open_session(
        &self,
        subject: String,
        email: Option<String>,
    ) -> Result<Arc<UserSession>, LoginError> {
        self.sweep();
        let mut sessions = self.sessions.write().expect("sessions lock");
        if let Some(existing) = sessions
            .values()
            .find(|s| s.subject.as_deref() == Some(subject.as_str()))
        {
            existing.touch();
            return Ok(Arc::clone(existing));
        }
        let signed_in = sessions.values().filter(|s| !s.is_visitor()).count();
        if self.max_sessions > 0 && signed_in >= self.max_sessions {
            return Err(LoginError::Capacity);
        }
        let session = self.new_session(Some(subject), email);
        sessions.insert(session.id.clone(), Arc::clone(&session));
        Ok(session)
    }

    /// Open a visitor's workspace. Never reused: a visitor has no identity to
    /// reuse it by, and the cookie is the only handle there is.
    pub fn open_visitor_session(&self) -> Result<Arc<UserSession>, LoginError> {
        self.sweep();
        let mut sessions = self.sessions.write().expect("sessions lock");
        let visitors = sessions.values().filter(|s| s.is_visitor()).count();
        if self.max_visitors > 0 && visitors >= self.max_visitors {
            return Err(LoginError::Capacity);
        }
        let session = self.new_session(None, None);
        sessions.insert(session.id.clone(), Arc::clone(&session));
        Ok(session)
    }

    fn new_session(&self, subject: Option<String>, email: Option<String>) -> Arc<UserSession> {
        Arc::new(UserSession {
            id: mcpg_aauth_core::rand_token(256),
            subject,
            email,
            engine: Arc::new(
                Engine::new(Mode::Hosted, self.frame_buffer).with_max_targets(self.max_targets),
            ),
            created: Instant::now(),
            last_seen: Mutex::new(Instant::now()),
        })
    }

    /// Resolve a session id, refreshing its idle clock.
    pub fn lookup(&self, id: &str) -> Option<Arc<UserSession>> {
        let session = self
            .sessions
            .read()
            .expect("sessions lock")
            .get(id)
            .cloned()?;
        if session.expired() {
            return None;
        }
        session.touch();
        Some(session)
    }

    /// Resolve an IdP access token to a session, for API clients that cannot
    /// hold a cookie. The token is verified against the issuer's JWKS, and
    /// its `sub` names the same workspace the browser flow would open.
    pub async fn lookup_bearer(&self, token: &str) -> Option<Arc<UserSession>> {
        #[derive(serde::Deserialize)]
        struct Sub {
            sub: String,
            #[serde(default)]
            email: Option<String>,
        }
        // Audience is not constrained here: the deployment's IdP client is
        // the audience by construction, and the CP applies the same posture.
        let claims: Sub = self
            .client
            .verify_signed_claims(token, &[], false)
            .await
            .ok()?;
        self.open_session(claims.sub, claims.email).ok()
    }

    /// Open a session without a provider round trip.
    ///
    /// Test-only, and named so: it is how an integration test gets a caller
    /// past the sign-in boundary without standing up an IdP. It cannot be
    /// reached from a request — nothing routes to it.
    #[doc(hidden)]
    pub fn open_session_for_test(&self, subject: String) -> Arc<UserSession> {
        self.open_session(subject, None)
            .expect("test session within capacity")
    }

    pub fn end(&self, id: &str) {
        self.sessions.write().expect("sessions lock").remove(id);
    }

    /// Signed-in sessions currently open.
    pub fn session_count(&self) -> usize {
        self.sessions
            .read()
            .expect("sessions lock")
            .values()
            .filter(|s| !s.is_visitor())
            .count()
    }

    /// Visitor workspaces currently open.
    pub fn visitor_count(&self) -> usize {
        self.sessions
            .read()
            .expect("sessions lock")
            .values()
            .filter(|s| s.is_visitor())
            .count()
    }

    /// Drop expired logins-in-flight and idle sessions.
    ///
    /// Called on the login paths rather than from a timer: this process has
    /// no background reaper, and the moments that matter — a new login, a new
    /// session — are exactly when the maps grow.
    fn sweep(&self) {
        self.pending
            .lock()
            .expect("pending lock")
            .retain(|_, p| p.created.elapsed() <= PENDING_TTL);
        self.sessions
            .write()
            .expect("sessions lock")
            .retain(|_, s| !s.expired());
    }

    /// `Set-Cookie` for a freshly opened signed-in session.
    pub fn session_cookie(&self, id: &str) -> String {
        self.cookie(id, SESSION_IDLE_TTL)
    }

    /// `Set-Cookie` for a freshly opened visitor workspace. Same cookie,
    /// shorter life — the browser forgets it when the server would.
    pub fn visitor_cookie(&self, id: &str) -> String {
        self.cookie(id, VISITOR_IDLE_TTL)
    }

    fn cookie(&self, id: &str, max_age: Duration) -> String {
        let secure = if self.cookie_secure() { "; Secure" } else { "" };
        // SameSite=Lax, not None: the cookie must survive the top-level
        // redirect back from the provider, and must not ride a cross-site
        // subrequest.
        format!(
            "{SESSION_COOKIE}={id}; HttpOnly{secure}; SameSite=Lax; Path={}; Max-Age={}",
            self.home(),
            max_age.as_secs()
        )
    }

    pub fn clearing_cookie(&self) -> String {
        let secure = if self.cookie_secure() { "; Secure" } else { "" };
        format!(
            "{SESSION_COOKIE}=; HttpOnly{secure}; SameSite=Lax; Path={}; Max-Age=0",
            self.home()
        )
    }
}

/// The path of `public_url` without a trailing `/`; `""` when it has none
/// or does not parse.
fn base_path_of(public_url: &str) -> String {
    url::Url::parse(public_url)
        .map(|u| u.path().trim_end_matches('/').to_owned())
        .unwrap_or_default()
}

/// Read the session id out of a `Cookie` header.
pub fn session_from_cookies(header: Option<&str>) -> Option<String> {
    header?.split(';').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name.trim() == SESSION_COOKIE).then(|| value.trim().to_owned())
    })
}

/// Constrain a post-login redirect to a same-origin path.
///
/// Anything that could leave this origin — an absolute URL, a
/// scheme-relative `//host`, a backslash some browsers normalize to `/` — is
/// refused (`None`, and the caller goes home instead). A login endpoint that
/// forwards to an attacker-supplied URL is an open redirect, and it is worth
/// more here than usual because the user has just been asked to trust the
/// page.
fn safe_next(next: &str) -> Option<String> {
    let candidate = next.trim();
    (candidate.starts_with('/')
        && !candidate.starts_with("//")
        && !candidate.starts_with("/\\")
        && !candidate.contains('\\'))
    .then(|| candidate.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> HostedAuth {
        HostedAuth::new(
            "https://idp.example".parse().unwrap(),
            "mcpg-inspector".to_owned(),
            None,
            "https://inspector.mcpg.cloud".to_owned(),
            64,
            2,
            3,
        )
    }

    #[test]
    fn each_subject_gets_its_own_workspace() {
        let auth = auth();
        let a = auth.open_session("user-a".into(), None).unwrap();
        let b = auth.open_session("user-b".into(), None).unwrap();
        assert_ne!(a.id, b.id);

        let spec: crate::engine::target::TargetSpec =
            serde_json::from_value(serde_json::json!({"url": "https://one.example/mcp"})).unwrap();
        assert!(a.engine.add_target(spec).is_ok());
        assert_eq!(a.engine.list().len(), 1);
        assert_eq!(
            b.engine.list().len(),
            0,
            "one user's targets must not appear in another's workspace"
        );
    }

    #[test]
    fn signing_in_twice_reuses_the_workspace() {
        let auth = auth();
        let first = auth.open_session("user-a".into(), None).unwrap();
        let second = auth.open_session("user-a".into(), None).unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(auth.session_count(), 1);
    }

    #[test]
    fn capacity_is_refused_rather_than_exceeded() {
        let auth = auth();
        auth.open_session("a".into(), None).unwrap();
        auth.open_session("b".into(), None).unwrap();
        assert!(matches!(
            auth.open_session("c".into(), None),
            Err(LoginError::Capacity)
        ));
    }

    #[test]
    fn a_workspace_caps_its_targets() {
        let auth = auth();
        let session = auth.open_session("a".into(), None).unwrap();
        for n in 0..3 {
            let spec: crate::engine::target::TargetSpec = serde_json::from_value(
                serde_json::json!({"url": format!("https://s{n}.example/mcp")}),
            )
            .unwrap();
            assert!(session.engine.add_target(spec).is_ok());
        }
        let spec: crate::engine::target::TargetSpec =
            serde_json::from_value(serde_json::json!({"url": "https://over.example/mcp"})).unwrap();
        let err = match session.engine.add_target(spec) {
            Err(e) => e,
            Ok(_) => panic!("the cap must refuse a fourth target"),
        };
        assert!(err.contains("target limit reached"), "{err}");
    }

    /// Hosted workspaces inherit the locked-down profile — a per-session
    /// engine that forgot its mode would re-open stdio spawning.
    #[test]
    fn a_workspace_is_hosted_mode() {
        let auth = auth();
        let session = auth.open_session("a".into(), None).unwrap();
        assert_eq!(session.engine.mode(), Mode::Hosted);
        let spec: crate::engine::target::TargetSpec =
            serde_json::from_value(serde_json::json!({"command": "sh", "args": ["-c", "echo"]}))
                .unwrap();
        assert!(session.engine.add_target(spec).is_err());
    }

    #[test]
    fn a_session_can_be_looked_up_and_ended() {
        let auth = auth();
        let session = auth.open_session("a".into(), None).unwrap();
        assert!(auth.lookup(&session.id).is_some());
        auth.end(&session.id);
        assert!(auth.lookup(&session.id).is_none());
        assert!(auth.lookup("not-a-session").is_none());
    }

    fn tenant_spec(url: &str) -> crate::engine::target::TargetSpec {
        serde_json::from_value(serde_json::json!({ "url": url, "bearer": "s" })).unwrap()
    }

    fn with_visitors(max_visitors: usize) -> HostedAuth {
        auth().with_visitor_targets(
            vec![super::super::visitor::UrlPattern::parse("https://*.mcpg.cloud/mcp").unwrap()],
            max_visitors,
        )
    }

    /// A visitor's workspace is theirs alone and never the shared one, and a
    /// visitor is not a signed-in user: no subject, no arbitrary dial.
    #[test]
    fn a_visitor_gets_a_private_workspace_without_an_identity() {
        let auth = with_visitors(0);
        let a = auth.open_visitor_session().unwrap();
        let b = auth.open_visitor_session().unwrap();
        assert_ne!(a.id, b.id, "visitors are never folded into one workspace");
        assert!(a.is_visitor() && a.subject.is_none());
        let spec = auth
            .visitor_target(&tenant_spec("https://acme.mcpg.cloud/mcp"))
            .expect("a listed URL is admitted");
        assert_eq!(spec.bearer, None, "a visitor's credential is not kept");
        a.engine.add_target(spec).unwrap();
        assert_eq!(a.engine.list().len(), 1);
        assert_eq!(b.engine.list().len(), 0);
        assert_eq!(auth.visitor_count(), 2);
        assert_eq!(
            auth.session_count(),
            0,
            "visitors do not count as signed in"
        );
        assert!(auth.lookup(&a.id).is_some());
    }

    #[test]
    fn without_patterns_nothing_is_admitted() {
        let auth = auth();
        assert!(
            auth.visitor_target(&tenant_spec("https://acme.mcpg.cloud/mcp"))
                .is_none()
        );
        let auth = with_visitors(0);
        assert!(
            auth.visitor_target(&tenant_spec("https://example.com/mcp"))
                .is_none()
        );
    }

    /// Visitors and signed-in users are capped apart, so a flood of links
    /// cannot lock users out and users cannot lock visitors out.
    #[test]
    fn visitor_capacity_is_its_own() {
        let auth = with_visitors(1);
        auth.open_visitor_session().unwrap();
        assert!(matches!(
            auth.open_visitor_session(),
            Err(LoginError::Capacity)
        ));
        // Two signed-in sessions are the cap `auth()` sets; the visitor
        // occupies neither slot.
        auth.open_session("a".into(), None).unwrap();
        auth.open_session("b".into(), None).unwrap();
        assert!(matches!(
            auth.open_session("c".into(), None),
            Err(LoginError::Capacity)
        ));
    }

    #[test]
    fn the_visitor_cookie_is_the_session_cookie_with_a_shorter_life() {
        let auth = with_visitors(0);
        let cookie = auth.visitor_cookie("abc");
        assert!(cookie.starts_with("mcpg_inspector_session=abc"));
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(
            cookie.contains(&format!("Max-Age={}", VISITOR_IDLE_TTL.as_secs())),
            "{cookie}"
        );
        assert!(VISITOR_IDLE_TTL < SESSION_IDLE_TTL);
    }

    #[test]
    fn the_cookie_is_httponly_and_scoped() {
        let auth = auth();
        let cookie = auth.session_cookie("abc");
        assert!(cookie.starts_with("mcpg_inspector_session=abc"));
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Lax"), "{cookie}");
        assert!(cookie.contains("Secure"), "{cookie}");
        assert!(auth.clearing_cookie().contains("Max-Age=0"));
    }

    /// A `Secure` cookie is dropped by the browser over plain http, which
    /// would look like a login that succeeded and then did not exist.
    #[test]
    fn plain_http_origins_omit_secure() {
        let auth = HostedAuth::new(
            "https://idp.example".parse().unwrap(),
            "id".into(),
            None,
            "http://localhost:7846".into(),
            64,
            0,
            0,
        );
        assert!(!auth.session_cookie("abc").contains("Secure"));
    }

    #[test]
    fn cookies_are_parsed_out_of_a_crowded_header() {
        assert_eq!(
            session_from_cookies(Some("a=1; mcpg_inspector_session=xyz; b=2")).as_deref(),
            Some("xyz")
        );
        assert_eq!(
            session_from_cookies(Some("mcpg_inspector_session=only")).as_deref(),
            Some("only")
        );
        assert_eq!(session_from_cookies(Some("other=1")), None);
        assert_eq!(session_from_cookies(None), None);
    }

    /// The post-login redirect is attacker-influenced, so anything that
    /// could leave this origin is refused.
    #[test]
    fn the_post_login_redirect_cannot_leave_this_origin() {
        assert_eq!(safe_next("/targets/1").as_deref(), Some("/targets/1"));
        assert_eq!(safe_next("/").as_deref(), Some("/"));
        for hostile in [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "/redirect\\evil",
            "javascript:alert(1)",
            "",
        ] {
            assert_eq!(safe_next(hostile), None, "{hostile} must not survive");
        }
    }

    fn auth_under(public_url: &str) -> HostedAuth {
        HostedAuth::new(
            "https://idp.example".parse().unwrap(),
            "mcpg-inspector".to_owned(),
            None,
            public_url.to_owned(),
            100,
            10,
            10,
        )
    }

    /// Served under a path, the cookie, the home page and the CORS origin
    /// all follow it; the origin alone never carries the path.
    #[test]
    fn a_public_url_with_a_path_scopes_cookie_home_and_origin() {
        let auth = auth_under("https://mcpg.cloud/inspector/");
        assert_eq!(auth.base_path(), "/inspector");
        assert_eq!(auth.home(), "/inspector");
        assert_eq!(auth.origin(), "https://mcpg.cloud");
        assert!(auth.session_cookie("abc").contains("; Path=/inspector;"));
        assert!(auth.clearing_cookie().contains("; Path=/inspector;"));

        let root = auth_under("https://inspector.mcpg.cloud");
        assert_eq!(root.base_path(), "");
        assert_eq!(root.home(), "/");
        assert_eq!(root.origin(), "https://inspector.mcpg.cloud");
        assert!(root.session_cookie("abc").contains("; Path=/;"));
    }
}
