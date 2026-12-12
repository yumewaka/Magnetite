//! ACME (RFC 8555) automatic TLS via the HTTP-01 challenge (FR-9).
//!
//! When `[domains.proxy.acme]` is enabled, a background task obtains and renews
//! certificates from an ACME CA (Let's Encrypt by default). It manages:
//!
//! - the **shared SAN certificate** named in the ACME settings (`certificate_name`,
//!   covering every host in `domains`), and
//! - every **ACME-managed certificate** in the cert store (`acme_managed`), each re-issued
//!   in place under its own name for the hosts on its SAN — so a manually imported
//!   certificate can be switched to automatic renewal from the Web UI without touching the
//!   vhosts that reference it, and one failing host cannot block the others' renewals.
//!
//! The HTTP-01 challenge token is served on the proxy's plain HTTP listener (port 80 must
//! be reachable from the CA); issued certificates are stored in the shared DB cert store,
//! where the hot-reload SNI resolver (FR-8) picks them up without a restart. Each attempt's
//! outcome is recorded per certificate (shown on the certificates page), a failure raises
//! an alert, and certificates nearing expiry raise an alert whether ACME manages them or
//! not — so an expiry can no longer happen silently.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, Order, OrderStatus, RetryPolicy,
};
use magnetite_core::config::AcmeConfig;
use magnetite_core::domain::DomainKey;
use magnetite_core::domains::proxy::model::{AcmeCertStatus, Certificate};
use magnetite_core::models::common::Severity;
use magnetite_db::{Db, NewAlert};
use tokio::sync::watch;

/// Shared HTTP-01 challenge responses: challenge token → key authorization. The HTTP
/// handler serves these at `/.well-known/acme-challenge/<token>`; the ACME task fills an
/// entry before asking the CA to validate and clears it once the order completes.
pub(crate) type ChallengeStore = Arc<Mutex<HashMap<String, String>>>;

/// Proxy-KV key under which the ACME account credentials are persisted.
const KV_ACCOUNT: &str = "acme_account_credentials";
/// Let's Encrypt production directory URL.
const LE_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt staging directory URL (untrusted certs, generous rate limits).
const LE_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Default certificate name in the cert store when not configured.
const DEFAULT_CERT_NAME: &str = "acme";
/// Default renew-before window (days of remaining validity).
const DEFAULT_RENEW_BEFORE_DAYS: i64 = 30;
/// Assumed validity window when recording the issued cert (LE issues 90-day certs; the
/// stored `not_after` only drives renewal timing — the cert PEM itself is authoritative).
const ASSUMED_VALIDITY_DAYS: i64 = 89;
/// How often the manager re-reads its (DB-backed) settings and re-checks the certificates.
/// Short so a Web-UI change or a renew-now request is picked up within ~a minute; the
/// check itself is a cheap local DB read (the CA is only contacted when issuance is due).
const RELOAD_INTERVAL: Duration = Duration::from_secs(60);
/// Back-off (minutes) before retrying a certificate whose last attempt failed (don't hammer
/// the CA: Let's Encrypt allows only a few failed validations per host per hour). A renewal
/// requested from the Web UI bypasses it.
const RETRY_INTERVAL_MINUTES: i64 = 15;
/// Raise a failure alert on the first failure and then once per this many consecutive
/// failures (≈ daily at the 15-minute back-off), so a persistent failure keeps reminding
/// without flooding the alert list.
const ALERT_EVERY_FAILURES: u32 = 96;
/// A failure with this few days of validity left (or an already expired / missing
/// certificate) is alerted as Critical rather than Warning.
const CRITICAL_DAYS_LEFT: i64 = 7;
/// Certificates served by an enabled TLS vhost with this few days left are alerted by the
/// daily expiry scan (ACME-managed or not).
const EXPIRY_ALERT_DAYS: i64 = 14;
/// Delay before the first expiry scan (lets the first renewal pass run first).
const EXPIRY_SCAN_FIRST: Duration = Duration::from_secs(10 * 60);
/// Interval between expiry scans.
const EXPIRY_SCAN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// How long to wait for the CA to validate the challenges / issue the certificate. The
/// instant-acme default (≈30 s) is too short for a multi-host order under load, and a
/// timeout there also withdrew the challenge responses mid-validation, failing the order.
fn order_policy() -> RetryPolicy {
    RetryPolicy::new()
        .initial_delay(Duration::from_secs(1))
        .backoff(1.5)
        .timeout(Duration::from_secs(180))
}

/// Resolved ACME settings (from [`AcmeConfig`]). `None` when ACME is disabled.
#[derive(Clone, Debug)]
pub(crate) struct AcmeSettings {
    directory_url: String,
    contact_email: Option<String>,
    renew_before_days: i64,
    /// The shared SAN certificate, when any domain is configured for it. `None` when ACME
    /// only renews per-certificate (`acme_managed`) entries.
    shared: Option<AcmeTarget>,
}

/// One certificate the manager keeps issued: stored under `certificate_name`, covering
/// `domains` (the first is the subject CN, all are SANs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AcmeTarget {
    certificate_name: String,
    domains: Vec<String>,
}

impl AcmeSettings {
    /// Build settings from config, or `None` when ACME is disabled.
    pub(crate) fn from_config(cfg: &AcmeConfig) -> Option<Self> {
        if !cfg.enabled {
            return None;
        }
        let domains = normalize_domains(&cfg.domains);
        let shared = (!domains.is_empty()).then(|| AcmeTarget {
            certificate_name: cfg
                .certificate_name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .unwrap_or(DEFAULT_CERT_NAME)
                .to_string(),
            domains,
        });
        let directory_url = cfg.directory_url.clone().unwrap_or_else(|| {
            if cfg.staging {
                LE_STAGING.to_string()
            } else {
                LE_PRODUCTION.to_string()
            }
        });
        Some(Self {
            directory_url,
            contact_email: cfg
                .contact_email
                .as_ref()
                .map(|e| e.trim().to_string())
                .filter(|e| !e.is_empty()),
            renew_before_days: cfg
                .renew_before_days
                .unwrap_or(DEFAULT_RENEW_BEFORE_DAYS)
                .max(1),
            shared,
        })
    }
}

/// Trim, lowercase, drop blanks and duplicates (order preserved — the first is the CN).
fn normalize_domains<S: AsRef<str>>(domains: &[S]) -> Vec<String> {
    let mut seen = HashSet::new();
    domains
        .iter()
        .map(|d| d.as_ref().trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty() && seen.insert(d.clone()))
        .collect()
}

/// Run the ACME manager: seed the DB settings from `seed` on first run, then poll the
/// DB-backed settings, obtaining/renewing every managed certificate as needed, until
/// shutdown. Runs as a background task spawned by the proxy. Because the settings live in
/// the DB (edited from the Web UI), a domain added at runtime is picked up on the next poll
/// and — via the SAN-drift check — re-issued onto the certificate WITHOUT a restart.
pub(crate) async fn run_acme_manager(
    db: Db,
    seed: Option<AcmeConfig>,
    challenges: ChallengeStore,
    mut shutdown: watch::Receiver<bool>,
) {
    // Seed from the file config once; an operator-edited DB row wins thereafter.
    if let Err(e) = db.ensure_acme_config(seed).await {
        tracing::warn!("proxy ACME: could not seed settings: {e}");
    }
    tracing::info!("proxy ACME: manager started (settings are DB-backed / hot-reloaded)");

    let mut last_desc: Option<String> = None;
    let mut next_expiry_scan = tokio::time::Instant::now() + EXPIRY_SCAN_FIRST;
    loop {
        match current_settings(&db).await {
            Some(settings) => {
                let targets = collect_targets(&db, &settings).await;
                // Log when the effective set changes (enable / domain add / cert switched).
                let desc = describe_targets(&targets, &settings.directory_url);
                if last_desc.as_deref() != Some(desc.as_str()) {
                    tracing::info!("proxy ACME: managing {desc}");
                    last_desc = Some(desc);
                }
                for target in &targets {
                    process_target(&db, &settings, target, &challenges).await;
                }
            }
            None => {
                // ACME disabled: idle and re-check (it may be enabled later).
                if last_desc.take().is_some() {
                    tracing::info!("proxy ACME: now disabled; idle");
                }
            }
        }
        if tokio::time::Instant::now() >= next_expiry_scan {
            scan_expiring_certificates(&db).await;
            next_expiry_scan = tokio::time::Instant::now() + EXPIRY_SCAN_INTERVAL;
        }
        tokio::select! {
            _ = tokio::time::sleep(RELOAD_INTERVAL) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

/// One log line describing the managed set, e.g. `acme [a.example.com] via <dir>`.
fn describe_targets(targets: &[AcmeTarget], directory_url: &str) -> String {
    let list: Vec<String> = targets
        .iter()
        .map(|t| format!("'{}' {:?}", t.certificate_name, t.domains))
        .collect();
    format!("[{}] via {directory_url}", list.join(", "))
}

/// Load the current effective ACME settings from the DB, or `None` when disabled / unset.
async fn current_settings(db: &Db) -> Option<AcmeSettings> {
    match db.get_acme_config().await {
        Ok(Some(cfg)) => AcmeSettings::from_config(&cfg),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!("proxy ACME: could not read settings ({e})");
            None
        }
    }
}

/// Every certificate the manager keeps issued: the shared SAN certificate (when configured)
/// followed by each `acme_managed` certificate in the store, whose hosts come from its SAN
/// (falling back to the SANs in its PEM, then its subject CN). A certificate whose hosts
/// cannot be determined gets that recorded as its status instead of becoming a target.
async fn collect_targets(db: &Db, settings: &AcmeSettings) -> Vec<AcmeTarget> {
    let mut targets: Vec<AcmeTarget> = settings.shared.iter().cloned().collect();
    let certs = match db.list_certificates().await {
        Ok(certs) => certs,
        Err(e) => {
            tracing::warn!("proxy ACME: cannot list certificates ({e})");
            return targets;
        }
    };
    for cert in certs.iter().filter(|c| c.acme_managed) {
        if targets.iter().any(|t| t.certificate_name == cert.name) {
            continue; // the shared definition wins for its own name
        }
        let mut domains = normalize_domains(&cert.san);
        if domains.is_empty() {
            domains = pem_domains(db, &cert.name).await;
        }
        if domains.is_empty() {
            domains = normalize_domains(subject_cn(&cert.subject).as_slice());
        }
        if domains.is_empty() {
            record_config_error(
                db,
                &cert.name,
                "証明書の SAN / サブジェクトからホスト名を特定できないため ACME で更新できません。",
            )
            .await;
            continue;
        }
        targets.push(AcmeTarget {
            certificate_name: cert.name.clone(),
            domains,
        });
    }
    targets
}

/// The DNS SANs of a stored certificate's leaf PEM (empty when unparsable / none).
async fn pem_domains(db: &Db, name: &str) -> Vec<String> {
    match db.get_certificate_material(name).await {
        Ok(Some(material)) => leaf_dns_names(&material.cert_chain_pem),
        _ => Vec::new(),
    }
}

/// The DNS subject-alternative names of the first certificate in `pem`.
fn leaf_dns_names(pem: &str) -> Vec<String> {
    use x509_parser::prelude::*;
    let Ok((_, pem)) = parse_x509_pem(pem.as_bytes()) else {
        return Vec::new();
    };
    let Ok(cert) = pem.parse_x509() else {
        return Vec::new();
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    let names: Vec<&str> = san
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::DNSName(d) => Some(*d),
            _ => None,
        })
        .collect();
    normalize_domains(&names)
}

/// The `CN=` value of a subject string such as `CN=app.example.com, O=Example`.
fn subject_cn(subject: &str) -> Option<String> {
    subject.split(',').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        let value = value.trim();
        (key.trim().eq_ignore_ascii_case("CN") && !value.is_empty()).then(|| value.to_string())
    })
}

/// Record a configuration problem (one that no retry can fix) as the certificate's status,
/// writing only when it changed so the minute-by-minute poll does not churn the DB.
async fn record_config_error(db: &Db, name: &str, message: &str) {
    let mut status = db.acme_cert_status(name).await.unwrap_or_default();
    if status.last_error.as_deref() == Some(message) {
        return;
    }
    tracing::warn!("proxy ACME: certificate '{name}': {message}");
    status.last_error = Some(message.to_string());
    if let Err(e) = db.set_acme_cert_status(name, &status).await {
        tracing::warn!("proxy ACME: could not record status for '{name}': {e}");
    }
}

/// Issue/renew one target when it is due (missing, within the renew window, SAN drift) and
/// not backing off after a recent failure — or unconditionally when a renewal was requested
/// from the Web UI since the last attempt. Records the outcome and alerts on failure.
async fn process_target(
    db: &Db,
    settings: &AcmeSettings,
    target: &AcmeTarget,
    challenges: &ChallengeStore,
) {
    let name = target.certificate_name.as_str();
    if let Some(wildcard) = target.domains.iter().find(|d| d.starts_with("*.")) {
        let message = format!(
            "ワイルドカード '{wildcard}' は HTTP-01 では発行できません（DNS-01 が必要）。\
             対象ホストを個別に列挙してください。"
        );
        record_config_error(db, name, &message).await;
        return;
    }
    let now = Utc::now();
    let status = db.acme_cert_status(name).await.unwrap_or_default();
    let requested_at = db.acme_renewal_requested_at(name).await.ok().flatten();
    let cert = match db.list_certificates().await {
        Ok(certs) => certs.into_iter().find(|c| c.name == name),
        Err(e) => {
            tracing::warn!("proxy ACME: cannot list certificates ({e}); skipping '{name}'");
            return;
        }
    };
    let reason = if is_renewal_requested(requested_at, status.last_attempt_at) {
        "renewal requested from the Web UI".to_string()
    } else if is_backing_off(&status, now) {
        return;
    } else {
        match renewal_reason(cert.as_ref(), target, settings.renew_before_days, now) {
            Some(reason) => reason,
            None => return,
        }
    };
    tracing::info!("proxy ACME: certificate '{name}': {reason}; issuing");

    let result = obtain_certificate(db, settings, target, challenges).await;
    let mut status = status;
    status.last_attempt_at = Some(now);
    match result {
        Ok(()) => {
            tracing::info!("proxy ACME: certificate '{name}' issued/renewed successfully");
            status.last_success_at = Some(Utc::now());
            status.last_error = None;
            status.consecutive_failures = 0;
        }
        Err(e) => {
            tracing::error!(
                "proxy ACME: issuance of '{name}' for {:?} failed: {e}",
                target.domains
            );
            status.consecutive_failures = status.consecutive_failures.saturating_add(1);
            if status.consecutive_failures % ALERT_EVERY_FAILURES == 1 {
                raise_failure_alert(db, target, cert.as_ref(), status.consecutive_failures, &e)
                    .await;
            }
            status.last_error = Some(e);
        }
    }
    if let Err(e) = db.set_acme_cert_status(name, &status).await {
        tracing::warn!("proxy ACME: could not record status for '{name}': {e}");
    }
}

/// Whether a Web-UI renewal request is still pending: made after the last attempt began
/// (or before any attempt at all).
fn is_renewal_requested(
    requested_at: Option<DateTime<Utc>>,
    last_attempt_at: Option<DateTime<Utc>>,
) -> bool {
    match (requested_at, last_attempt_at) {
        (Some(req), Some(attempt)) => req > attempt,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// Whether the last attempt failed recently enough that the next one must wait.
fn is_backing_off(status: &AcmeCertStatus, now: DateTime<Utc>) -> bool {
    status.last_error.is_some()
        && status.last_attempt_at.is_some_and(|at| {
            now.signed_duration_since(at) < chrono::Duration::minutes(RETRY_INTERVAL_MINUTES)
        })
}

/// Why `target` must be (re-)issued now, or `None` when its stored certificate is still
/// good: missing, within the renew-before window, or no longer covering every configured
/// domain (SAN drift — the single certificate must be re-issued to add a host; checking
/// only expiry meant a newly-added domain was never actually put on the cert).
fn renewal_reason(
    cert: Option<&Certificate>,
    target: &AcmeTarget,
    renew_before_days: i64,
    now: DateTime<Utc>,
) -> Option<String> {
    let Some(cert) = cert else {
        return Some("not issued yet".to_string());
    };
    let remaining = cert.not_after.signed_duration_since(now).num_days();
    if remaining <= renew_before_days {
        return Some(format!("{remaining} day(s) of validity left"));
    }
    uncovered_domain(&cert.san, &target.domains)
        .map(|missing| format!("does not yet cover '{missing}'"))
}

/// The first configured domain not present in the certificate's SAN list (case-insensitive),
/// or `None` when the cert already covers every configured domain.
fn uncovered_domain(cert_san: &[String], domains: &[String]) -> Option<String> {
    let covered: HashSet<String> = cert_san
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    domains
        .iter()
        .find(|d| !covered.contains(&d.trim().to_ascii_lowercase()))
        .cloned()
}

/// Alert that issuing `target` failed. Critical when the certificate is missing, expired or
/// within [`CRITICAL_DAYS_LEFT`] days of expiry (users will see TLS errors soon), else Warning.
async fn raise_failure_alert(
    db: &Db,
    target: &AcmeTarget,
    cert: Option<&Certificate>,
    consecutive_failures: u32,
    error: &str,
) {
    let days_left = cert.map(|c| c.not_after.signed_duration_since(Utc::now()).num_days());
    let severity = match days_left {
        Some(days) if days > CRITICAL_DAYS_LEFT => Severity::Warning,
        _ => Severity::Critical,
    };
    let validity = match days_left {
        Some(days) if days < 0 => "既に期限切れ".to_string(),
        Some(days) => format!("残り {days} 日"),
        None => "未発行".to_string(),
    };
    let summary = format!(
        "ACME 証明書「{}」（{}）の発行/更新に {consecutive_failures} 回連続で失敗しました\
         （{validity}）。エラー: {error}",
        target.certificate_name,
        target.domains.join(", "),
    );
    let alert = NewAlert {
        domain: DomainKey::Proxy,
        severity,
        summary,
        source_ref: Some(format!("acme:{}", target.certificate_name)),
        rule_ref: Some("acme-renewal".to_string()),
        suppressed: false,
    };
    if let Err(e) = db.raise_alert(alert).await {
        tracing::warn!("proxy ACME: could not raise failure alert: {e}");
    }
}

/// Alert on every certificate that an enabled TLS vhost serves and that expires within
/// [`EXPIRY_ALERT_DAYS`] (or already has) — manually managed ones included, which nothing
/// else renews. Runs daily, so an approaching expiry keeps reminding until it is fixed.
async fn scan_expiring_certificates(db: &Db) {
    let (Ok(certs), Ok(vhosts)) = (db.list_certificates().await, db.list_vhosts().await) else {
        tracing::warn!("proxy ACME: expiry scan could not read certificates / vhosts");
        return;
    };
    let in_use: HashSet<&str> = vhosts
        .iter()
        .filter(|v| v.enabled && v.tls_enabled)
        .filter_map(|v| v.certificate_ref.as_deref())
        .collect();
    let now = Utc::now();
    for cert in certs.iter().filter(|c| in_use.contains(c.name.as_str())) {
        let Some(alert) = expiry_alert(cert, now) else {
            continue;
        };
        if let Err(e) = db.raise_alert(alert).await {
            tracing::warn!("proxy ACME: could not raise expiry alert: {e}");
        }
    }
}

/// The expiry alert for `cert` at `now`, or `None` while it has more than
/// [`EXPIRY_ALERT_DAYS`] left. Critical once expired, Warning before.
fn expiry_alert(cert: &Certificate, now: DateTime<Utc>) -> Option<NewAlert> {
    let days_left = cert.not_after.signed_duration_since(now).num_days();
    if days_left > EXPIRY_ALERT_DAYS {
        return None;
    }
    let expired = cert.not_after <= now;
    let state = if expired {
        "期限切れです".to_string()
    } else {
        format!("あと {days_left} 日で期限切れになります")
    };
    let hint = if cert.acme_managed {
        "ACME 自動更新が成功していません。Proxy → 証明書 で更新状況を確認してください。"
    } else {
        "手動管理の証明書です。Proxy → 証明書 の「ACME 自動更新に切替」で自動更新にできます。"
    };
    Some(NewAlert {
        domain: DomainKey::Proxy,
        severity: if expired {
            Severity::Critical
        } else {
            Severity::Warning
        },
        summary: format!(
            "証明書「{}」（{}）が{state}（有効期限 {}）。{hint}",
            cert.name,
            cert.san.join(", "),
            cert.not_after.format("%Y-%m-%d"),
        ),
        source_ref: Some(format!("cert-expiry:{}", cert.name)),
        rule_ref: Some("cert-expiry".to_string()),
        suppressed: false,
    })
}

/// Run one ACME order end-to-end: register/restore the account, answer the HTTP-01
/// challenges, finalize with a fresh key + CSR, and store the issued certificate.
async fn obtain_certificate(
    db: &Db,
    settings: &AcmeSettings,
    target: &AcmeTarget,
    challenges: &ChallengeStore,
) -> Result<(), String> {
    let account = load_or_create_account(db, settings).await?;

    let identifiers: Vec<Identifier> = target
        .domains
        .iter()
        .map(|d| Identifier::Dns(d.clone()))
        .collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| format!("new order: {e}"))?;

    // Whatever happens, withdraw the challenge responses we published so stale tokens
    // don't linger in the shared map.
    let mut tokens: Vec<String> = Vec::new();
    let result = complete_order(&mut order, &target.domains, challenges, &mut tokens).await;
    clear_tokens(challenges, &tokens);
    let (key_pem, cert_chain_pem) = result?;

    // Store into the shared cert store; the FR-8 hot-reload resolver serves it next refresh.
    let (leaf_pem, chain_pem) = split_leaf_chain(&cert_chain_pem);
    let now = Utc::now();
    // Record the certificate's REAL validity window (parsed from the issued leaf), so
    // renewal timing follows the certificate rather than an assumed 89-day guess.
    let (not_before, not_after) = leaf_validity(&leaf_pem).unwrap_or_else(|| {
        tracing::warn!(
            "proxy ACME: could not parse issued certificate validity; \
             assuming now + {ASSUMED_VALIDITY_DAYS} day(s) for renewal timing"
        );
        (now, now + chrono::Duration::days(ASSUMED_VALIDITY_DAYS))
    });
    let subject = format!("CN={}", target.domains[0]);
    db.upsert_certificate(
        &target.certificate_name,
        &subject,
        "ACME",
        &target.domains,
        not_before,
        not_after,
        &leaf_pem,
        chain_pem.as_deref(),
        Some(&key_pem),
        "acme",
    )
    .await
    .map_err(|e| format!("store certificate: {e}"))?;
    Ok(())
}

/// Answer the order's HTTP-01 challenges, wait for validation, finalize with a fresh key +
/// CSR and download the chain. Returns `(key_pem, cert_chain_pem)`. Every challenge token
/// published is pushed onto `tokens` so the caller can withdraw them afterwards.
async fn complete_order(
    order: &mut Order,
    domains: &[String],
    challenges: &ChallengeStore,
    tokens: &mut Vec<String>,
) -> Result<(String, String), String> {
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result.map_err(|e| format!("authorization: {e}"))?;
        if authz.status == AuthorizationStatus::Valid {
            continue;
        }
        let host = authz.identifier().to_string();
        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .ok_or_else(|| format!("{host}: no HTTP-01 challenge offered"))?;
        let token = challenge.token.clone();
        let key_auth = challenge.key_authorization().as_str().to_string();
        if let Ok(mut map) = challenges.lock() {
            map.insert(token.clone(), key_auth);
        }
        tokens.push(token);
        challenge
            .set_ready()
            .await
            .map_err(|e| format!("{host}: set challenge ready: {e}"))?;
    }

    // Wait for the CA to validate the challenges and move the order to `Ready`. On
    // failure, name the hosts that failed validation and why.
    let policy = order_policy();
    let status = match order.poll_ready(&policy).await {
        Ok(status) => status,
        Err(e) => {
            let detail = authorization_failures(order).await;
            return Err(format!("poll order ready: {e} [{detail}]"));
        }
    };
    if status != OrderStatus::Ready {
        let detail = authorization_failures(order).await;
        return Err(format!("order did not become ready ({status:?}): {detail}"));
    }

    // Generate a fresh key pair + CSR for the domains and request finalization.
    let key_pem = finalize(order, domains).await?;
    let cert_chain_pem = order
        .poll_certificate(&policy)
        .await
        .map_err(|e| format!("poll certificate: {e}"))?;
    Ok((key_pem, cert_chain_pem))
}

/// Which hosts failed validation and why (the CA's per-challenge problem documents), so
/// the recorded error names the culprit — e.g. a host whose DNS no longer points here —
/// instead of a bare "order invalid".
async fn authorization_failures(order: &mut Order) -> String {
    let mut failures: Vec<String> = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let Ok(authz) = result else {
            continue;
        };
        if authz.status == AuthorizationStatus::Valid {
            continue;
        }
        let reason = authz
            .challenges
            .iter()
            .find_map(|c| c.error.as_ref().map(ToString::to_string))
            .unwrap_or_else(|| format!("{:?}", authz.status));
        failures.push(format!("{}: {reason}", authz.identifier()));
    }
    if failures.is_empty() {
        "no per-host failure reported by the CA".to_string()
    } else {
        failures.join("; ")
    }
}

/// Restore the ACME account from persisted credentials, or register a new one and persist
/// its credentials so later renewals reuse the same account.
async fn load_or_create_account(db: &Db, settings: &AcmeSettings) -> Result<Account, String> {
    if let Ok(Some(json)) = db.get_proxy_kv(KV_ACCOUNT).await {
        match serde_json::from_str::<AccountCredentials>(&json) {
            Ok(creds) => {
                match Account::builder()
                    .map_err(|e| format!("ACME client: {e}"))?
                    .from_credentials(creds)
                    .await
                {
                    Ok(account) => return Ok(account),
                    Err(e) => tracing::warn!(
                        "proxy ACME: stored account credentials rejected ({e}); registering anew"
                    ),
                }
            }
            Err(e) => tracing::warn!("proxy ACME: stored account credentials corrupt ({e})"),
        }
    }

    let contact_string = settings
        .contact_email
        .as_ref()
        .map(|e| format!("mailto:{e}"));
    let contact: Vec<&str> = contact_string.as_deref().into_iter().collect();
    let new_account = NewAccount {
        contact: &contact,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, credentials) = Account::builder()
        .map_err(|e| format!("ACME client: {e}"))?
        .create(&new_account, settings.directory_url.clone(), None)
        .await
        .map_err(|e| format!("register account: {e}"))?;
    match serde_json::to_string(&credentials) {
        Ok(json) => {
            if let Err(e) = db.set_proxy_kv(KV_ACCOUNT, &json).await {
                tracing::warn!("proxy ACME: could not persist account credentials: {e}");
            }
        }
        Err(e) => tracing::warn!("proxy ACME: could not serialize account credentials: {e}"),
    }
    Ok(account)
}

/// Generate an ECDSA key pair and CSR (SANs = the order's domains) and finalize the order.
/// Returns the private key as PEM (to store alongside the issued certificate).
async fn finalize(order: &mut Order, domains: &[String]) -> Result<String, String> {
    let mut params =
        rcgen::CertificateParams::new(domains.to_vec()).map_err(|e| format!("CSR params: {e}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("key generation: {e}"))?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("CSR: {e}"))?;
    order
        .finalize_csr(csr.der().as_ref())
        .await
        .map_err(|e| format!("finalize order: {e}"))?;
    Ok(key_pair.serialize_pem())
}

/// Split a PEM certificate chain into the leaf certificate and the remaining chain.
fn split_leaf_chain(pem: &str) -> (String, Option<String>) {
    const MARK: &str = "-----END CERTIFICATE-----";
    match pem.find(MARK) {
        Some(idx) => {
            let end = idx + MARK.len();
            let leaf = pem[..end].trim_start().to_string();
            let rest = pem[end..].trim();
            let chain = (!rest.is_empty()).then(|| rest.to_string());
            (leaf, chain)
        }
        None => (pem.trim().to_string(), None),
    }
}

/// Parse the leaf certificate's validity window `(notBefore, notAfter)` from its PEM,
/// so the stored record — which drives renewal timing — reflects the certificate the
/// CA actually issued rather than an assumed 89-day window. Returns `None` if the PEM
/// cannot be parsed or its dates are out of `DateTime` range (the caller then falls
/// back to the assumed window); the PEM itself always remains authoritative for serving.
fn leaf_validity(leaf_pem: &str) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    use x509_parser::prelude::*;
    let (_, pem) = parse_x509_pem(leaf_pem.as_bytes()).ok()?;
    let cert = pem.parse_x509().ok()?;
    let validity = cert.validity();
    let not_before = DateTime::from_timestamp(validity.not_before.timestamp(), 0)?;
    let not_after = DateTime::from_timestamp(validity.not_after.timestamp(), 0)?;
    Some((not_before, not_after))
}

/// Remove served challenge responses once an order completes (or fails).
fn clear_tokens(challenges: &ChallengeStore, tokens: &[String]) {
    if let Ok(mut map) = challenges.lock() {
        for token in tokens {
            map.remove(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_validity_parses_the_real_window() {
        // A self-signed cert with a known validity window; leaf_validity must read
        // exactly those dates (not an assumed 89-day guess).
        let mut params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2025, 3, 1);
        params.not_after = rcgen::date_time_ymd(2025, 5, 30);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();

        let (nb, na) = leaf_validity(&pem).expect("parse the issued validity");
        assert_eq!(
            nb,
            DateTime::parse_from_rfc3339("2025-03-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc)
        );
        assert_eq!(
            na,
            DateTime::parse_from_rfc3339("2025-05-30T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc)
        );
        // Non-cert input yields None, so the caller falls back to the assumed window.
        assert!(
            leaf_validity("-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----").is_none()
        );
        assert!(leaf_validity("not a pem at all").is_none());
    }

    #[test]
    fn settings_disabled_when_not_enabled() {
        let cfg = AcmeConfig {
            enabled: false,
            domains: vec!["example.com".into()],
            ..Default::default()
        };
        assert!(AcmeSettings::from_config(&cfg).is_none());
    }

    #[test]
    fn settings_without_domains_manage_only_per_certificate_targets() {
        // Enabled with no shared domains is valid now: ACME still renews the certificates
        // marked `acme_managed`, there is just no shared SAN certificate.
        let cfg = AcmeConfig {
            enabled: true,
            domains: vec!["  ".into()],
            ..Default::default()
        };
        let s = AcmeSettings::from_config(&cfg).expect("enabled settings");
        assert!(s.shared.is_none());
    }

    #[test]
    fn settings_defaults_and_staging_url() {
        let cfg = AcmeConfig {
            enabled: true,
            staging: true,
            domains: vec!["Example.COM".into(), "www.example.com".into()],
            ..Default::default()
        };
        let s = AcmeSettings::from_config(&cfg).expect("settings");
        assert_eq!(s.directory_url, LE_STAGING);
        assert_eq!(s.renew_before_days, 30);
        let shared = s.shared.expect("shared target");
        assert_eq!(shared.certificate_name, "acme");
        // domains are lowercased.
        assert_eq!(shared.domains, vec!["example.com", "www.example.com"]);
    }

    #[test]
    fn explicit_directory_overrides_staging() {
        let cfg = AcmeConfig {
            enabled: true,
            staging: true,
            directory_url: Some("https://ca.internal/dir".into()),
            domains: vec!["example.com".into()],
            certificate_name: Some("wildcard".into()),
            renew_before_days: Some(45),
            ..Default::default()
        };
        let s = AcmeSettings::from_config(&cfg).expect("settings");
        assert_eq!(s.directory_url, "https://ca.internal/dir");
        assert_eq!(s.renew_before_days, 45);
        assert_eq!(s.shared.expect("shared").certificate_name, "wildcard");
    }

    fn cert(name: &str, san: &[&str], not_after: DateTime<Utc>, managed: bool) -> Certificate {
        Certificate {
            id: String::new(),
            created_at: not_after,
            updated_at: not_after,
            created_by: "admin".into(),
            name: name.into(),
            subject: format!("CN={}", san.first().copied().unwrap_or("")),
            issuer: "R3".into(),
            san: san.iter().map(|s| s.to_string()).collect(),
            serial: None,
            fingerprint_sha256: None,
            not_before: not_after - chrono::Duration::days(90),
            not_after,
            key_present: true,
            acme_managed: managed,
        }
    }

    fn target(name: &str, domains: &[&str]) -> AcmeTarget {
        AcmeTarget {
            certificate_name: name.into(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
        }
    }

    #[test]
    fn renewal_reason_covers_missing_expiring_drift_and_fresh() {
        let now = Utc::now();
        let t = target("drive", &["drive.example.com"]);
        assert!(
            renewal_reason(None, &t, 30, now).is_some(),
            "missing ⇒ issue"
        );
        // Already expired (the reported incident) ⇒ renew.
        let expired = cert(
            "drive",
            &["drive.example.com"],
            now - chrono::Duration::days(3),
            true,
        );
        assert!(renewal_reason(Some(&expired), &t, 30, now).is_some());
        let expiring = cert(
            "drive",
            &["drive.example.com"],
            now + chrono::Duration::days(20),
            true,
        );
        assert!(renewal_reason(Some(&expiring), &t, 30, now).is_some());
        let fresh = cert(
            "drive",
            &["drive.example.com"],
            now + chrono::Duration::days(80),
            true,
        );
        assert!(renewal_reason(Some(&fresh), &t, 30, now).is_none());
        // A host added to the target but not on the cert ⇒ re-issue.
        let wider = target("drive", &["drive.example.com", "git.example.com"]);
        assert!(renewal_reason(Some(&fresh), &wider, 30, now)
            .is_some_and(|r| r.contains("git.example.com")));
    }

    #[test]
    fn renew_request_is_honoured_once_per_request() {
        let t0 = Utc::now();
        let later = t0 + chrono::Duration::seconds(5);
        assert!(!is_renewal_requested(None, None));
        assert!(!is_renewal_requested(None, Some(t0)));
        assert!(
            is_renewal_requested(Some(t0), None),
            "never attempted ⇒ run"
        );
        assert!(
            is_renewal_requested(Some(later), Some(t0)),
            "requested after attempt ⇒ run"
        );
        assert!(
            !is_renewal_requested(Some(t0), Some(later)),
            "already attempted ⇒ done"
        );
    }

    #[test]
    fn backoff_only_after_a_recent_failure() {
        let now = Utc::now();
        let failed_recently = AcmeCertStatus {
            last_attempt_at: Some(now - chrono::Duration::minutes(5)),
            last_error: Some("boom".into()),
            consecutive_failures: 1,
            ..Default::default()
        };
        assert!(is_backing_off(&failed_recently, now));
        let failed_long_ago = AcmeCertStatus {
            last_attempt_at: Some(now - chrono::Duration::minutes(RETRY_INTERVAL_MINUTES + 1)),
            ..failed_recently.clone()
        };
        assert!(!is_backing_off(&failed_long_ago, now));
        let succeeded = AcmeCertStatus {
            last_attempt_at: Some(now - chrono::Duration::minutes(1)),
            last_success_at: Some(now),
            ..Default::default()
        };
        assert!(!is_backing_off(&succeeded, now));
    }

    #[test]
    fn expiry_alert_window_and_severity() {
        let now = Utc::now();
        let fresh = cert(
            "a",
            &["a.example.com"],
            now + chrono::Duration::days(60),
            false,
        );
        assert!(expiry_alert(&fresh, now).is_none());
        let soon = cert(
            "a",
            &["a.example.com"],
            now + chrono::Duration::days(10),
            false,
        );
        let alert = expiry_alert(&soon, now).expect("within window");
        assert_eq!(alert.severity, Severity::Warning);
        assert!(
            alert.summary.contains("ACME 自動更新に切替"),
            "manual cert gets the hint"
        );
        let expired = cert(
            "a",
            &["a.example.com"],
            now - chrono::Duration::days(1),
            true,
        );
        let alert = expiry_alert(&expired, now).expect("expired");
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.source_ref.as_deref(), Some("cert-expiry:a"));
    }

    #[test]
    fn domains_from_pem_and_subject() {
        let params = rcgen::CertificateParams::new(vec![
            "Drive.Example.com".to_string(),
            "www.drive.example.com".to_string(),
        ])
        .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        assert_eq!(
            leaf_dns_names(&pem),
            vec!["drive.example.com", "www.drive.example.com"]
        );
        assert!(leaf_dns_names("garbage").is_empty());
        assert_eq!(
            subject_cn("CN=git.example.com, O=Example").as_deref(),
            Some("git.example.com")
        );
        assert_eq!(
            subject_cn("O=Example, cn = a.example.com").as_deref(),
            Some("a.example.com")
        );
        assert!(subject_cn("O=Example").is_none());
        assert_eq!(
            normalize_domains(&[" A.example.com ", "a.example.com", "", "b.example.com"]),
            vec!["a.example.com", "b.example.com"]
        );
    }

    #[test]
    fn split_leaf_chain_separates_leaf_and_rest() {
        let leaf = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let inter = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----";
        let full = format!("{leaf}\n{inter}\n");
        let (got_leaf, got_chain) = split_leaf_chain(&full);
        assert_eq!(got_leaf, leaf);
        assert_eq!(got_chain.as_deref(), Some(inter));
    }

    #[test]
    fn split_leaf_chain_single_cert_has_no_chain() {
        let leaf = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let (got_leaf, got_chain) = split_leaf_chain(leaf);
        assert_eq!(got_leaf, leaf.trim());
        assert!(got_chain.is_none());
    }

    #[test]
    fn uncovered_domain_detects_san_drift() {
        // Cert already covers both configured domains → nothing to re-issue for.
        assert_eq!(
            uncovered_domain(
                &["a.example.com".into(), "b.example.com".into()],
                &["a.example.com".into(), "b.example.com".into()],
            ),
            None
        );
        // A newly-added domain not on the cert → returned (triggers re-issue).
        assert_eq!(
            uncovered_domain(
                &["a.example.com".into()],
                &["a.example.com".into(), "b.example.com".into()],
            )
            .as_deref(),
            Some("b.example.com")
        );
        // Case-insensitive coverage.
        assert_eq!(
            uncovered_domain(&["A.Example.COM".into()], &["a.example.com".into()],),
            None
        );
    }

    /// Regression: instant-acme builds its HTTPS client from the process-level rustls
    /// `CryptoProvider`; with none installed it panics on the first ACME call, so issuance
    /// never even started. The binary installs `ring` at startup — do the same here, then
    /// drive the exact `Account::builder().create()` path against an unreachable directory
    /// and assert we get a NETWORK error, not a provider panic. Without the install this
    /// test panics instead of returning `Err`.
    #[tokio::test]
    async fn acme_client_setup_uses_installed_crypto_provider_without_panicking() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let contact: Vec<&str> = Vec::new();
        let new_account = NewAccount {
            contact: &contact,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let result = Account::builder()
            .expect("ACME client builder should not panic once a provider is installed")
            .create(
                &new_account,
                // Unreachable directory: the call must fail on the network, having already
                // safely constructed the TLS client.
                "https://127.0.0.1:1/directory".to_string(),
                None,
            )
            .await;
        assert!(
            result.is_err(),
            "unreachable ACME directory must return an error, not succeed"
        );
    }
}
