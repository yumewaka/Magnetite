//! Login and first-run setup (S-Login / AC-01/02/03). One page handles both:
//! when no account exists it shows the admin-setup form, otherwise the login
//! form. The form logs in to a local account or — when an embedded-LDAP provider
//! is enabled — to Magnetite's own directory; upstream OAuth providers appear as
//! "log in with …" buttons below it.

use crate::server_fns::auth::{
    list_login_providers, needs_setup, LdapLogin, LocalLogin, LoginProvider, SetupFirstAdmin,
};
use leptos::prelude::*;
use magnetite_core::domains::sso::model::is_redirect_provider;
use magnetite_core::i18n::use_i18n;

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
    // Show the error of whichever login ran last.
    let last_error = RwSignal::new(Option::<String>::None);
    Effect::new(move |_| {
        if let Some(Err(e)) = local_login.value().get() {
            last_error.set(Some(e.to_string()));
        }
    });
    Effect::new(move |_| {
        if let Some(Err(e)) = ldap_login.value().get() {
            last_error.set(Some(e.to_string()));
        }
    });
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
                });
            }
            None => {
                local_login.dispatch(LocalLogin {
                    username: username.get(),
                    password: password.get(),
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
        <SsoLoginOptions providers=providers/>
    }
}

/// "Log in with …" buttons for each enabled upstream (redirect) SSO provider.
/// Rendered only when at least one is configured; embedded-LDAP providers are served
/// by the credential form instead. Each button is a full-page link to the axum
/// federation start endpoint (not client-side routing).
#[component]
fn SsoLoginOptions(providers: ProvidersResource) -> impl IntoView {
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
                    let href = format!("/auth/sso/{}/start", p.name);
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
