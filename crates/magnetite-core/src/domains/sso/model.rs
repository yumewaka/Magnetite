//! SSO domain data (07_data_sso): the management face of the unified auth
//! platform — upstream IdP providers, registered OIDC clients and issued SSO
//! sessions. Tenants are fully removed (single implicit tenant).
//!
//! Secrets are never projected: models carry a `has_secret` flag, and the raw
//! secret lives server-side only (07_data_sso §5.1).

use crate::authz::Role;
use crate::domains::ldap::validate::normalize_dn;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Provider type of Magnetite's own embedded LDAP directory. Unlike the OAuth kinds
/// it involves no redirect: the login page posts the username and password, which
/// are verified in-process against the directory.
pub const PROVIDER_TYPE_LDAP: &str = "ldap";

/// Whether `provider_type` logs in through an OAuth redirect to an upstream IdP (as
/// opposed to the in-process [`PROVIDER_TYPE_LDAP`] credential form).
pub fn is_redirect_provider(provider_type: &str) -> bool {
    provider_type != PROVIDER_TYPE_LDAP
}

/// An upstream/federated IdP provider (07_data_sso §2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provider {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub created_by: String,
    pub name: String,
    /// `oidc` / `google` / `github` / `azure` / `custom` / `ldap`.
    pub provider_type: String,
    #[serde(default)]
    pub issuer: Option<String>,
    pub client_id: String,
    /// Whether a client secret is stored (the value itself is never returned).
    pub has_secret: bool,
    #[serde(default)]
    pub authorize_url: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub userinfo_url: Option<String>,
    pub scopes: Vec<String>,
    pub redirect_uri: String,
    /// OAuth kinds: let an identity with no matching local account in as `Viewer`.
    /// `ldap`: let a directory user in no role group in as `Viewer`.
    pub auto_provision: bool,
    pub enabled: bool,
    /// `ldap` only: directory group (its `cn` or full DN) whose members log in as
    /// `Admin`.
    #[serde(default)]
    pub admin_group: Option<String>,
    /// `ldap` only: directory group (its `cn` or full DN) whose members log in as
    /// `Operator`.
    #[serde(default)]
    pub operator_group: Option<String>,
}

/// The full server-side login configuration for an upstream provider, **including
/// its client secret** — used only by the login flows (OAuth redirect or embedded
/// LDAP credential check), never projected to the browser. Distinct from
/// [`Provider`] (the masked management view).
#[derive(Debug, Clone)]
pub struct ProviderLoginConfig {
    pub name: String,
    pub provider_type: String,
    pub client_id: String,
    pub client_secret: String,
    pub authorize_url: Option<String>,
    pub token_url: Option<String>,
    pub userinfo_url: Option<String>,
    pub scopes: Vec<String>,
    pub redirect_uri: String,
    pub auto_provision: bool,
    pub enabled: bool,
    pub admin_group: Option<String>,
    pub operator_group: Option<String>,
}

/// A directory group a user belongs to, as seen by the embedded-LDAP login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMembership {
    pub dn: String,
    pub cn: String,
}

impl GroupMembership {
    /// Whether a configured group reference names this group: equal to its `cn` or,
    /// when it looks like a DN, to its DN (both case-insensitively). A blank
    /// reference names nothing.
    fn is_named_by(&self, reference: &str) -> bool {
        let reference = reference.trim();
        if reference.is_empty() {
            return false;
        }
        if reference.contains('=') {
            normalize_dn(&compact_dn(reference)) == normalize_dn(&compact_dn(&self.dn))
        } else {
            reference.eq_ignore_ascii_case(&self.cn)
        }
    }
}

/// Drop the insignificant spaces around RDN separators (`cn=a, dc=b` → `cn=a,dc=b`)
/// so a hand-typed DN compares equal to the stored one.
fn compact_dn(dn: &str) -> String {
    dn.split(',').map(str::trim).collect::<Vec<_>>().join(",")
}

impl ProviderLoginConfig {
    /// Portal role for an embedded-LDAP user from their group memberships: the
    /// Admin group wins over the Operator group; a user in neither gets `Viewer`
    /// only when `auto_provision` is set, otherwise `None` (login refused).
    pub fn ldap_login_role(&self, memberships: &[GroupMembership]) -> Option<Role> {
        let in_group = |group: &Option<String>| {
            group
                .as_deref()
                .is_some_and(|g| memberships.iter().any(|m| m.is_named_by(g)))
        };
        if in_group(&self.admin_group) {
            Some(Role::Admin)
        } else if in_group(&self.operator_group) {
            Some(Role::Operator)
        } else if self.auto_provision {
            Some(Role::Viewer)
        } else {
            None
        }
    }
}

/// A registered OIDC client / relying party (07_data_sso §3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClient {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub created_by: String,
    pub client_name: String,
    /// Issued OAuth client id.
    pub client_id: String,
    pub has_secret: bool,
    /// `confidential` / `public`.
    pub client_type: String,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    /// `client_secret_basic` / `client_secret_post` / `none`.
    pub token_endpoint_auth_method: String,
    #[serde(default)]
    pub provider_ref: Option<String>,
    pub enabled: bool,
}

/// An issued SSO session (07_data_sso §4). Tokens are never projected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoSession {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub created_by: String,
    pub session_ref: String,
    pub subject: String,
    #[serde(default)]
    pub client_ref: Option<String>,
    #[serde(default)]
    pub provider_ref: Option<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
}

impl SsoSession {
    /// Whether the session is currently active (not revoked, not expired).
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ldap_config(admin: Option<&str>, operator: Option<&str>, auto: bool) -> ProviderLoginConfig {
        ProviderLoginConfig {
            name: "Directory".into(),
            provider_type: PROVIDER_TYPE_LDAP.into(),
            client_id: String::new(),
            client_secret: String::new(),
            authorize_url: None,
            token_url: None,
            userinfo_url: None,
            scopes: Vec::new(),
            redirect_uri: String::new(),
            auto_provision: auto,
            enabled: true,
            admin_group: admin.map(Into::into),
            operator_group: operator.map(Into::into),
        }
    }

    fn group(cn: &str) -> GroupMembership {
        GroupMembership {
            dn: format!("cn={cn},ou=Groups,dc=example,dc=com"),
            cn: cn.into(),
        }
    }

    #[test]
    fn admin_group_wins_over_operator_group() {
        let cfg = ldap_config(Some("mag-admins"), Some("mag-ops"), false);
        let both = [group("mag-ops"), group("mag-admins")];
        assert_eq!(cfg.ldap_login_role(&both), Some(Role::Admin));
        assert_eq!(
            cfg.ldap_login_role(&[group("mag-ops")]),
            Some(Role::Operator)
        );
    }

    #[test]
    fn group_matches_by_cn_or_dn_case_insensitively() {
        let by_cn = ldap_config(Some("MAG-Admins"), None, false);
        assert_eq!(
            by_cn.ldap_login_role(&[group("mag-admins")]),
            Some(Role::Admin)
        );
        let by_dn = ldap_config(
            Some("CN=mag-admins, OU=Groups, DC=example, DC=com"),
            None,
            false,
        );
        assert_eq!(
            by_dn.ldap_login_role(&[group("mag-admins")]),
            Some(Role::Admin)
        );
        // A DN reference does not match a different group that shares the cn elsewhere.
        let other_ou = GroupMembership {
            dn: "cn=mag-admins,ou=Other,dc=example,dc=com".into(),
            cn: "mag-admins".into(),
        };
        assert_eq!(by_dn.ldap_login_role(&[other_ou]), None);
    }

    #[test]
    fn user_outside_role_groups_needs_auto_provision() {
        let strict = ldap_config(Some("mag-admins"), Some("mag-ops"), false);
        assert_eq!(strict.ldap_login_role(&[group("staff")]), None);
        assert_eq!(strict.ldap_login_role(&[]), None);
        let open = ldap_config(Some("mag-admins"), Some("mag-ops"), true);
        assert_eq!(open.ldap_login_role(&[group("staff")]), Some(Role::Viewer));
    }

    #[test]
    fn blank_group_reference_names_nothing() {
        let cfg = ldap_config(Some("  "), None, false);
        assert_eq!(cfg.ldap_login_role(&[group("mag-admins")]), None);
    }
}
