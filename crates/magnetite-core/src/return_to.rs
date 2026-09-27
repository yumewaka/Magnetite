//! Post-login "return to" handling, shared by the OIDC issuer (which sends an
//! unauthenticated `/oidc/authorize` to the login page), the login page and the
//! login flows (which send the user back once a session exists).
//!
//! The target always travels as a query parameter the browser controls, so it is
//! untrusted: [`sanitize_return_to`] only accepts a same-origin relative path, which
//! keeps the login page from being usable as an open redirect.

/// Query parameter carrying the post-login destination.
pub const RETURN_TO_PARAM: &str = "return_to";

/// Path of the portal login page.
pub const LOGIN_PATH: &str = "/auth/login";

/// Upper bound on an accepted target (an authorize URL with its PKCE challenge,
/// state and nonce is well under this).
const MAX_RETURN_TO_LEN: usize = 4096;

/// Accept `raw` only as a same-origin relative path: it must start with a single `/`
/// (not `//host` or `/\host`, which browsers treat as another origin) and contain no
/// backslash, whitespace or control character. Anything else — an absolute URL, a
/// `javascript:` URI, an empty or over-long value — yields `None`, and the caller
/// falls back to its default destination.
pub fn sanitize_return_to(raw: &str) -> Option<&str> {
    let mut chars = raw.chars();
    let starts_with_single_slash =
        chars.next() == Some('/') && !matches!(chars.next(), Some('/' | '\\'));
    let is_clean = raw
        .chars()
        .all(|c| c != '\\' && !c.is_whitespace() && !c.is_control());
    (starts_with_single_slash && is_clean && raw.len() <= MAX_RETURN_TO_LEN).then_some(raw)
}

/// Percent-encode `s` for use as a single query-parameter value: every byte outside
/// the RFC 3986 unreserved set is escaped.
pub fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `url` with the post-login destination appended as `return_to` (when it is a
/// valid one), e.g. the login page URL or an OAuth start link.
pub fn with_return_to(url: &str, return_to: Option<&str>) -> String {
    match return_to.and_then(sanitize_return_to) {
        Some(target) => {
            let sep = if url.contains('?') { '&' } else { '?' };
            format!(
                "{url}{sep}{RETURN_TO_PARAM}={}",
                percent_encode_component(target)
            )
        }
        None => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_same_origin_paths() {
        let authorize = "/oidc/authorize?client_id=mag-1&redirect_uri=https%3A%2F%2Fapp%2Fcb";
        assert_eq!(sanitize_return_to(authorize), Some(authorize));
        assert_eq!(sanitize_return_to("/"), Some("/"));
    }

    #[test]
    fn rejects_other_origins_and_schemes() {
        for bad in [
            "",
            "https://evil.example",
            "//evil.example/path",
            "/\\evil.example",
            "javascript:alert(1)",
            "oidc/authorize",
            "/path\\with-backslash",
            "/path with space",
            "/line\nbreak",
        ] {
            assert_eq!(sanitize_return_to(bad), None, "{bad:?} must be rejected");
        }
        assert_eq!(sanitize_return_to(&format!("/{}", "a".repeat(5000))), None);
    }

    #[test]
    fn encodes_query_value() {
        assert_eq!(
            percent_encode_component("/a?b=c&d=é"),
            "%2Fa%3Fb%3Dc%26d%3D%C3%A9"
        );
    }

    #[test]
    fn appends_only_valid_targets() {
        assert_eq!(
            with_return_to(LOGIN_PATH, Some("/oidc/authorize?x=1")),
            "/auth/login?return_to=%2Foidc%2Fauthorize%3Fx%3D1"
        );
        assert_eq!(
            with_return_to("/auth/sso/g/start?a=1", Some("/x")),
            "/auth/sso/g/start?a=1&return_to=%2Fx"
        );
        assert_eq!(with_return_to(LOGIN_PATH, Some("https://evil")), LOGIN_PATH);
        assert_eq!(with_return_to(LOGIN_PATH, None), LOGIN_PATH);
    }
}
