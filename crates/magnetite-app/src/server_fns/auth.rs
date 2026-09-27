//! Authentication server functions (F-01/F-10): current user, first-run setup,
//! local login, embedded-LDAP login and logout. Upstream OAuth logins run through
//! the federation router (`/auth/sso/{provider}/start`), not a server function.

use leptos::prelude::*;
use magnetite_core::models::CurrentUser;

/// Name of the session cookie (HttpOnly, per 05 §5).
#[cfg(feature = "ssr")]
pub const SESSION_COOKIE_NAME: &str = "magnetite_session";

/// Resolve the current user from the request's session cookie, re-validating
/// the session against the database each call (09 §6.5).
#[cfg(feature = "ssr")]
pub async fn current_user() -> Result<Option<CurrentUser>, ServerFnError> {
    use crate::state::AppState;
    use tower_cookies::Cookies;

    let cookies: Cookies = leptos_axum::extract()
        .await
        .map_err(|e| ServerFnError::new(format!("cookie extract failed: {e}")))?;
    let Some(cookie) = cookies.get(SESSION_COOKIE_NAME) else {
        return Ok(None);
    };
    let state = expect_context::<AppState>();
    let session = state
        .db
        .get_valid_session(cookie.value())
        .await
        .map_err(|e| ServerFnError::new(format!("session lookup failed: {e}")))?;
    Ok(session.map(|s| CurrentUser {
        subject: s.subject,
        display_name: s.display_name.unwrap_or_default(),
        email: s.email,
        role: s.role,
        auth_method: s.auth_method,
    }))
}

/// The authenticated user, or `None` if unauthenticated.
#[server(GetCurrentUser, "/api")]
pub async fn get_current_user() -> Result<Option<CurrentUser>, ServerFnError> {
    current_user().await
}

/// Whether first-run setup is required (no local accounts exist — AC-03).
#[server(NeedsSetup, "/api")]
pub async fn needs_setup() -> Result<bool, ServerFnError> {
    use crate::state::AppState;
    let state = expect_context::<AppState>();
    let has = state
        .db
        .has_accounts()
        .await
        .map_err(|e| ServerFnError::new(format!("account check failed: {e}")))?;
    Ok(!has)
}

/// An enabled SSO provider as the login page sees it (name + type). Safe to expose
/// unauthenticated: it carries no secret, only what the login page needs to render a
/// "log in with …" link to `/auth/sso/{name}/start` or, for the embedded-LDAP type,
/// a login-destination choice on the credential form.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LoginProvider {
    pub name: String,
    pub kind: String,
}

/// List the enabled upstream SSO providers for the (unauthenticated) login page.
/// Deliberately requires no session — it is called before the user has one.
#[server(ListLoginProviders, "/api")]
pub async fn list_login_providers() -> Result<Vec<LoginProvider>, ServerFnError> {
    use crate::state::AppState;
    let state = expect_context::<AppState>();
    let providers = state
        .db
        .list_enabled_provider_logins()
        .await
        .map_err(|e| ServerFnError::new(format!("provider list failed: {e}")))?;
    Ok(providers
        .into_iter()
        .map(|(name, kind)| LoginProvider { name, kind })
        .collect())
}

/// Create the first administrator account (only when none exist yet, AC-03),
/// then log the new admin in (establish a session + redirect to the dashboard)
/// so setup completes with an obvious screen transition.
#[server(SetupFirstAdmin, "/api")]
pub async fn setup_first_admin(username: String, password: String) -> Result<(), ServerFnError> {
    use crate::state::AppState;
    use magnetite_core::models::common::{ActionKind, OpResult};
    use magnetite_core::models::NewAuditEntry;

    let state = expect_context::<AppState>();
    let min = state.config.policy.password_min_length;
    if let Err(key) = magnetite_core::password::check_password(&password, min) {
        return Err(ServerFnError::new(key.to_string()));
    }
    let account = state
        .db
        .create_first_admin(&username, &password)
        .await
        .map_err(|e| ServerFnError::new(format!("setup failed: {e}")))?;

    let _ = state
        .db
        .append_audit(NewAuditEntry {
            actor: account.username.clone(),
            actor_role: account.role,
            domain: magnetite_core::domain::DomainKey::Portal,
            action: ActionKind::Create,
            target_kind: "local_account".into(),
            target_id: account.username.clone(),
            result: OpResult::Success,
            ip: client_ip().await,
            detail: None,
        })
        .await;

    // Auto-login the freshly created admin so the UI advances to the dashboard.
    start_session(
        &state,
        LoginIdentity::local(&account.username, account.role),
    )
    .await?;
    leptos_axum::redirect("/");
    Ok(())
}

/// Who a new session is for and how they authenticated.
#[cfg(feature = "ssr")]
struct LoginIdentity {
    subject: String,
    role: magnetite_core::authz::Role,
    auth_method: magnetite_core::models::common::AuthMethod,
    display_name: Option<String>,
    email: Option<String>,
}

#[cfg(feature = "ssr")]
impl LoginIdentity {
    /// A local portal account (display name = username).
    fn local(username: &str, role: magnetite_core::authz::Role) -> Self {
        Self {
            subject: username.to_string(),
            role,
            auth_method: magnetite_core::models::common::AuthMethod::Local,
            display_name: Some(username.to_string()),
            email: None,
        }
    }
}

/// Create a session for `identity` and set the session cookie. Returns the new
/// session id (for the audit record). Where the browser goes next is up to the
/// caller. Shared by local login, embedded-LDAP login and first-run setup.
#[cfg(feature = "ssr")]
async fn start_session(
    state: &crate::state::AppState,
    identity: LoginIdentity,
) -> Result<String, ServerFnError> {
    use chrono::Utc;
    use magnetite_core::models::common::AuthMethod;
    use magnetite_core::models::Session;
    use tower_cookies::{Cookie, Cookies};

    let now = Utc::now();
    let session = Session {
        session_id: uuid::Uuid::new_v4().to_string(),
        subject: identity.subject,
        auth_method: identity.auth_method,
        role: identity.role,
        display_name: identity.display_name,
        email: identity.email,
        sso_tokens: None,
        login_ip: client_ip().await,
        created_at: now,
        expires_at: now + chrono::Duration::hours(24),
        revoked_at: None,
    };
    state
        .db
        .create_session(&session)
        .await
        .map_err(|e| ServerFnError::new(format!("session create failed: {e}")))?;
    // Only a local account has a row to stamp; a directory user may share the name.
    if identity.auth_method == AuthMethod::Local {
        let _ = state.db.touch_last_login(&session.subject).await;
    }

    let cookies: Cookies = leptos_axum::extract()
        .await
        .map_err(|e| ServerFnError::new(format!("cookie extract failed: {e}")))?;
    let cookie: Cookie = Cookie::build((SESSION_COOKIE_NAME, session.session_id.clone()))
        .path("/")
        .http_only(true)
        .same_site(tower_cookies::cookie::SameSite::Lax)
        .into();
    cookies.add(cookie);
    Ok(session.session_id)
}

/// Where a successful login sends the browser. A valid same-origin `return_to`
/// (e.g. the `/oidc/authorize` request that bounced an unauthenticated user here) is
/// handed back for the browser to load with a full navigation — it may be a non-UI
/// route the client router cannot render. Otherwise the dashboard, via the usual
/// server-function redirect, and `None`.
#[cfg(feature = "ssr")]
fn finish_login(return_to: Option<&str>) -> Option<String> {
    let target = return_to.and_then(magnetite_core::return_to::sanitize_return_to);
    if target.is_none() {
        leptos_axum::redirect("/");
    }
    target.map(str::to_string)
}

/// Record a login attempt in the audit log (best-effort).
#[cfg(feature = "ssr")]
async fn audit_login(
    state: &crate::state::AppState,
    actor: &str,
    role: magnetite_core::authz::Role,
    target_id: &str,
    success: bool,
    detail: Option<serde_json::Value>,
) {
    use magnetite_core::models::common::{ActionKind, OpResult};
    use magnetite_core::models::NewAuditEntry;

    let _ = state
        .db
        .append_audit(NewAuditEntry {
            actor: actor.to_string(),
            actor_role: role,
            domain: magnetite_core::domain::DomainKey::Portal,
            action: ActionKind::Login,
            target_kind: "session".into(),
            target_id: target_id.to_string(),
            result: if success {
                OpResult::Success
            } else {
                OpResult::Failure
            },
            ip: client_ip().await,
            detail,
        })
        .await;
}

/// Authenticate with a local username/password, establishing a session. Returns the
/// post-login destination for the browser to load when `return_to` is a valid
/// same-origin path, else `None` (redirected to the dashboard).
#[server(LocalLogin, "/api")]
pub async fn local_login(
    username: String,
    password: String,
    return_to: Option<String>,
) -> Result<Option<String>, ServerFnError> {
    use crate::state::AppState;
    use magnetite_core::authz::Role;

    let state = expect_context::<AppState>();
    let account = state
        .db
        .verify_login(&username, &password)
        .await
        .map_err(|e| ServerFnError::new(format!("login failed: {e}")))?;
    let Some(account) = account else {
        audit_login(&state, &username, Role::Viewer, &username, false, None).await;
        return Err(ServerFnError::new("login.error".to_string()));
    };

    let session_id = start_session(
        &state,
        LoginIdentity::local(&account.username, account.role),
    )
    .await?;
    audit_login(
        &state,
        &account.username,
        account.role,
        &session_id,
        true,
        None,
    )
    .await;
    Ok(finish_login(return_to.as_deref()))
}

/// Authenticate against Magnetite's own embedded LDAP directory through the enabled
/// `ldap` SSO provider `provider`. The password is verified in-process (as a simple
/// bind would) and the portal role comes from the user's directory groups: the
/// provider's Admin group, then its Operator group, else `Viewer` only when the
/// provider auto-provisions. Every refusal returns the same generic error so the
/// form never reveals whether the account exists or merely lacks a role. The return
/// value is the post-login destination, as for [`local_login`].
#[server(LdapLogin, "/api")]
pub async fn ldap_login(
    provider: String,
    username: String,
    password: String,
    return_to: Option<String>,
) -> Result<Option<String>, ServerFnError> {
    use crate::state::AppState;
    use magnetite_core::authz::Role;
    use magnetite_core::domains::sso::model::PROVIDER_TYPE_LDAP;
    use magnetite_core::models::common::AuthMethod;

    let state = expect_context::<AppState>();
    let refuse =
        |reason: &'static str| serde_json::json!({ "provider": provider, "reason": reason });

    let cfg = state
        .db
        .provider_login_config(&provider)
        .await
        .map_err(|e| ServerFnError::new(format!("login failed: {e}")))?
        .filter(|c| c.provider_type == PROVIDER_TYPE_LDAP);
    let Some(cfg) = cfg else {
        audit_login(
            &state,
            &username,
            Role::Viewer,
            &username,
            false,
            Some(refuse("unknown_or_disabled_provider")),
        )
        .await;
        return Err(ServerFnError::new("login.error".to_string()));
    };

    let identity = state
        .db
        .authenticate_ldap_user(&username, &password)
        .await
        .map_err(|e| ServerFnError::new(format!("login failed: {e}")))?;
    let Some(identity) = identity else {
        audit_login(
            &state,
            &username,
            Role::Viewer,
            &username,
            false,
            Some(refuse("bad_credentials")),
        )
        .await;
        return Err(ServerFnError::new("login.error".to_string()));
    };
    let Some(role) = cfg.ldap_login_role(&identity.groups) else {
        audit_login(
            &state,
            &identity.login,
            Role::Viewer,
            &identity.login,
            false,
            Some(refuse("no_role_group")),
        )
        .await;
        return Err(ServerFnError::new("login.error".to_string()));
    };

    let session_id = start_session(
        &state,
        LoginIdentity {
            subject: identity.login.clone(),
            role,
            auth_method: AuthMethod::Ldap,
            display_name: identity.display_name,
            email: identity.email,
        },
    )
    .await?;
    let detail = serde_json::json!({ "provider": provider, "dn": identity.dn });
    audit_login(
        &state,
        &identity.login,
        role,
        &session_id,
        true,
        Some(detail),
    )
    .await;
    Ok(finish_login(return_to.as_deref()))
}

/// Log out: revoke the session and clear the cookie (AC-05b / 09 §6.5).
#[server(Logout, "/api")]
pub async fn logout() -> Result<(), ServerFnError> {
    use crate::state::AppState;
    use magnetite_core::models::common::{ActionKind, OpResult};
    use magnetite_core::models::NewAuditEntry;
    use tower_cookies::Cookies;

    let cookies: Cookies = leptos_axum::extract()
        .await
        .map_err(|e| ServerFnError::new(format!("cookie extract failed: {e}")))?;
    if let Some(cookie) = cookies.get(SESSION_COOKIE_NAME) {
        let state = expect_context::<AppState>();
        let sid = cookie.value().to_string();
        let subject = state
            .db
            .get_valid_session(&sid)
            .await
            .ok()
            .flatten()
            .map(|s| s.subject)
            .unwrap_or_default();
        let _ = state.db.revoke_session(&sid).await;
        let _ = state
            .db
            .append_audit(NewAuditEntry {
                actor: subject.clone(),
                actor_role: magnetite_core::authz::Role::Viewer,
                domain: magnetite_core::domain::DomainKey::Portal,
                action: ActionKind::Logout,
                target_kind: "session".into(),
                target_id: sid,
                result: OpResult::Success,
                ip: client_ip().await,
                detail: None,
            })
            .await;
    }
    cookies.remove(
        tower_cookies::Cookie::build(SESSION_COOKIE_NAME)
            .path("/")
            .into(),
    );
    leptos_axum::redirect("/auth/login");
    Ok(())
}

/// Require an authenticated session whose role satisfies `action`, returning
/// the current user. Server-side authorization gate for every mutating and
/// reading server function (08_authz §3).
///
/// # Errors
/// Returns an error carrying the confirmed unauthenticated/forbidden message.
#[cfg(feature = "ssr")]
pub async fn require(
    action: magnetite_core::authz::ActionClass,
) -> Result<CurrentUser, ServerFnError> {
    let user = current_user()
        .await?
        .ok_or_else(|| ServerFnError::new("認証が必要です。"))?;
    if magnetite_core::authz::is_allowed(user.role, action) {
        Ok(user)
    } else {
        Err(ServerFnError::new("この操作を行う権限がありません。"))
    }
}

/// Best-effort source IP for audit records.
#[cfg(feature = "ssr")]
pub(crate) async fn client_ip() -> String {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    leptos_axum::extract::<ConnectInfo<SocketAddr>>()
        .await
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}
