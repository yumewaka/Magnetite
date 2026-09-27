//! Login and first-run setup (S-Login / AC-01/02/03). One page handles both:
//! when no account exists it shows the admin-setup form, otherwise the login
//! form. The form logs in to a local account or — when an embedded-LDAP provider
//! is enabled — to Magnetite's own directory; upstream OAuth providers appear as
//! "log in with …" buttons below it.
//!
//! A `return_to` query (set when the OIDC issuer bounces an unauthenticated
//! `/oidc/authorize` here) is carried into every login path, so a successful login
//! resumes that request and the user lands back in the application they came from.

use crate::server_fns::auth::{
    list_login_providers, needs_setup, LdapLogin, LocalLogin, LoginProvider, SetupFirstAdmin,
};
use leptos::prelude::*;
use leptos_router::hooks::use_query_map;
use magnetite_core::domains::sso::model::is_redirect_provider;
use magnetite_core::i18n::use_i18n;
use magnetite_core::return_to::{with_return_to, RETURN_TO_PARAM};

/// The login-page provider list, shared by the credential form and the buttons.
type ProvidersResource = Resource<Result<Vec<LoginProvider>, ServerFnError>>;

#[component]
pub fn LoginPage() -> impl IntoView {
    let setup_needed = Resource::new(|| (), |_| needs_setup());

    view! {
        <div class="auth-shell">
            <div class="auth-card">
                <Suspense fallback=|| view! { <p class="auth-loading">"…"</p> }>
                    {move || {
                        setup_needed
                            .get()
                            .map(|res| match res {
                                Ok(true) => view! { <SetupForm/> }.into_any(),
                                _ => view! { <LoginForm/> }.into_any(),
                            })
                    }}
                </Suspense>
            </div>
        </div>
    }
}

#[component]
fn LoginForm() -> impl IntoView {
    let i18n = use_i18n();
    let local_login = ServerAction::<LocalLogin>::new();
    let ldap_login = ServerAction::<LdapLogin>::new();
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let providers: ProvidersResource = Resource::new(|| (), |_| list_login_providers());
    // Post-login destination from the URL (validated server-side before use).
    let query = use_query_map();
    let return_to = Signal::derive(move || query.read().get(RETURN_TO_PARAM));

    // Enabled embedded-LDAP providers (credential-form logins, not redirects).
    let ldap_providers = move || {
        providers
            .get()
            .and_then(Result::ok)
            .map(|list| {
                list.into_iter()
                    .filter(|p| !is_redirect_provider(&p.kind))
                    .map(|p| p.name)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    // Where the form logs in: `None` = local account, `Some(name)` = that LDAP
    // provider. Defaults to the first LDAP provider once the list arrives — enabling
    // one means directory users are the common case; local admins can switch.
    let target = RwSignal::new(Option::<String>::None);
    let target_chosen = RwSignal::new(false);
    Effect::new(move |_| {
        if !target_chosen.get_untracked() {
            if let Some(first) = ldap_providers().into_iter().next() {
                target.set(Some(first));
            }
        }
    });

    let pending = move || local_login.pending().get() || ldap_login.pending().get();
    // Outcome of whichever login ran last: show its error, or follow the destination
    // the server handed back with a full page load (it may be a non-UI route such as
    // `/oidc/authorize`, which the client router cannot render). `Ok(None)` needs
    // nothing here: the server already redirected to the dashboard.
    let last_error = RwSignal::new(Option::<String>::None);
    let on_result = move |result: Option<Result<Option<String>, ServerFnError>>| match result {
        Some(Err(e)) => last_error.set(Some(e.to_string())),
        Some(Ok(Some(destination))) => {
            let _ = window().location().set_href(&destination);
        }
        _ => {}
    };
    Effect::new(move |_| on_result(local_login.value().get()));
    Effect::new(move |_| on_result(ldap_login.value().get()));
    let error = move || last_error.get().map(|e| i18n.t(&e).to_string());

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        last_error.set(None);
        match target.get() {
            Some(provider) => {
                ldap_login.dispatch(LdapLogin {
                    provider,
                    username: username.get(),
                    password: password.get(),
                    return_to: return_to.get(),
                });
            }
            None => {
                local_login.dispatch(LocalLogin {
                    username: username.get(),
                    password: password.get(),
                    return_to: return_to.get(),
                });
            }
        }
    };

    view! {
        <h1 class="auth-title">{move || i18n.t("login.title")}</h1>
        <form class="auth-form" on:submit=submit>
            {move || {
                let names = ldap_providers();
                (!names.is_empty()).then(|| {
                    let options = names
                        .into_iter()
                        .map(|n| view! { <option value=n.clone()>{n.clone()}</option> })
                        .collect_view();
                    view! {
                        <label class="field">
                            <span class="field-label">"ログイン先"</span>
                            <select
                                class="input"
                                prop:value=move || target.get().unwrap_or_default()
                                on:change=move |ev| {
                                    let v = event_target_value(&ev);
                                    target_chosen.set(true);
                                    target.set((!v.is_empty()).then_some(v));
                                }
                            >
                                {options}
                                <option value="">"ローカルアカウント"</option>
                            </select>
                        </label>
                    }
                })
            }}
            <label class="field">
                <span class="field-label">{move || i18n.t("login.username")}</span>
                <input
                    class="input"
                    type="text"
                    autocomplete="username"
                    prop:value=move || username.get()
                    on:input=move |ev| username.set(event_target_value(&ev))
                    required
                />
            </label>
            <label class="field">
                <span class="field-label">{move || i18n.t("login.password")}</span>
                <input
                    class="input"
                    type="password"
                    autocomplete="current-password"
                    prop:value=move || password.get()
                    on:input=move |ev| password.set(event_target_value(&ev))
                    required
                />
            </label>
            {move || error().map(|msg| view! { <p class="field-error" role="alert">{msg}</p> })}
            <button class="btn btn-primary btn-block" type="submit" prop:disabled=pending>
                {move || i18n.t("login.submit")}
            </button>
        </form>
        <SsoLoginOptions providers=providers return_to=return_to/>
    }
}

/// "Log in with …" buttons for each enabled upstream (redirect) SSO provider.
/// Rendered only when at least one is configured; embedded-LDAP providers are served
/// by the credential form instead. Each button is a full-page link to the axum
/// federation start endpoint (not client-side routing), carrying `return_to` so the
/// federation callback lands the user where the login started.
#[component]
fn SsoLoginOptions(
    providers: ProvidersResource,
    return_to: Signal<Option<String>>,
) -> impl IntoView {
    view! {
        <Suspense fallback=|| ()>
            {move || providers.get().map(|res| {
                let redirects: Vec<LoginProvider> = res
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|p| is_redirect_provider(&p.kind))
                    .collect();
                if redirects.is_empty() {
                    return ().into_any();
                }
                let buttons = redirects.into_iter().map(|p| {
                    let start = format!("/auth/sso/{}/start", p.name);
                    let href = with_return_to(&start, return_to.get().as_deref());
                    view! { <a class="btn btn-secondary btn-block" href=href>{format!("{} でログイン", p.name)}</a> }
                }).collect_view();
                view! {
                    <div class="sso-divider"><span>"または"</span></div>
                    <div class="sso-options">{buttons}</div>
                }.into_any()
            })}
        </Suspense>
    }
}

#[component]
fn SetupForm() -> impl IntoView {
    let i18n = use_i18n();
    let setup = ServerAction::<SetupFirstAdmin>::new();
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let confirm = RwSignal::new(String::new());
    let local_error = RwSignal::new(Option::<&'static str>::None);

    let server_error = move || {
        setup
            .value()
            .get()
            .and_then(|r| r.err())
            .map(|e| i18n.t(&e.to_string()).to_string())
    };

    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if password.get() != confirm.get() {
            local_error.set(Some("setup.error.mismatch"));
            return;
        }
        local_error.set(None);
        setup.dispatch(SetupFirstAdmin {
            username: username.get(),
            password: password.get(),
        });
    };

    view! {
        <h1 class="auth-title">{move || i18n.t("setup.title")}</h1>
        <p class="auth-desc">{move || i18n.t("setup.desc")}</p>
        <form class="auth-form" on:submit=submit>
            <label class="field">
                <span class="field-label">{move || i18n.t("setup.username")}</span>
                <input
                    class="input"
                    type="text"
                    prop:value=move || username.get()
                    on:input=move |ev| username.set(event_target_value(&ev))
                    required
                />
            </label>
            <label class="field">
                <span class="field-label">{move || i18n.t("setup.password")}</span>
                <input
                    class="input"
                    type="password"
                    prop:value=move || password.get()
                    on:input=move |ev| password.set(event_target_value(&ev))
                    required
                />
            </label>
            <label class="field">
                <span class="field-label">{move || i18n.t("setup.password_confirm")}</span>
                <input
                    class="input"
                    type="password"
                    prop:value=move || confirm.get()
                    on:input=move |ev| confirm.set(event_target_value(&ev))
                    required
                />
            </label>
            <p class="field-hint">{move || i18n.t("setup.password_policy")}</p>
            {move || local_error.get().map(|k| view! { <p class="field-error" role="alert">{i18n.t(k)}</p> })}
            {move || server_error().map(|msg| view! { <p class="field-error" role="alert">{msg}</p> })}
            <button class="btn btn-primary btn-block" type="submit" prop:disabled=move || setup.pending().get()>
                {move || i18n.t("setup.submit")}
            </button>
        </form>
    }
}
