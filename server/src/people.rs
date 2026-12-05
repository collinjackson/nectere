//! People on a server: the owner invites, an invitee makes an account, the owner lists and removes
//! accounts, and anyone sets their own password. These are nectere's own endpoints (under
//! `/nectere/v1/`), not part of the Nexus contract.

use crate::accounts::OWNER_ID;
use crate::{account, api_error, locked_down, unauthenticated, App};
use axum::{
    extract::{Form, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn routes() -> Router<App> {
    Router::new()
        .route("/invite/:code", get(invite_page).post(redeem))
        .route("/nectere/v1/invites", post(create_invite))
        .route("/nectere/v1/accounts", get(list_accounts))
        .route("/nectere/v1/accounts/:id", delete(remove_account))
        .route("/nectere/v1/password", put(set_password))
}

/// Escapes text for HTML.
pub fn esc(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            '\'' => "&#39;".into(),
            c => c.to_string(),
        })
        .collect()
}

/// An invite code as it may appear in a link: hex only, so nothing else reaches the page.
fn clean(code: &str) -> String {
    code.chars().filter(char::is_ascii_hexdigit).take(64).collect()
}

fn page(body: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>nectere</title>\
         <body style='font-family:system-ui;max-width:28rem;margin:4rem auto;padding:0 1rem'>{body}</body>"
    )
}

fn invite_form(code: &str, login: &str, name: &str, note: &str) -> String {
    page(&format!(
        "<h2>Make your account</h2>\
         <p>You were invited to this nectere server. Choose how you will sign in.</p>{note}\
         <form method=post action='/invite/{code}'>\
         <p><label>Your name<br><input name=name value='{name}' autocomplete=name style='font-size:1.1rem'></label></p>\
         <p><label>Login<br><input name=login value='{login}' autocomplete=username autocapitalize=none required style='font-size:1.1rem'></label><br>\
         <small>2 to 32 lower-case letters, digits, '.', '_' or '-'</small></p>\
         <p><label>Password<br><input name=password type=password autocomplete=new-password required minlength=10 style='font-size:1.1rem'></label><br>\
         <small>at least 10 characters</small></p>\
         <p><label>Password again<br><input name=password2 type=password autocomplete=new-password required style='font-size:1.1rem'></label></p>\
         <button style='font-size:1.1rem;padding:.5rem 1rem'>Make my account</button></form>",
        code = esc(code),
        login = esc(login),
        name = esc(name),
    ))
}

fn status(code: StatusCode, html: String) -> Response {
    let mut r = locked_down(html);
    *r.status_mut() = code;
    r
}

/// `GET /invite/{code}` — the form, while the invite is open.
async fn invite_page(State(app): State<App>, Path(code): Path<String>) -> Response {
    let code = clean(&code);
    if !app.world.registry.lock().unwrap().invite_open(&code) {
        return status(StatusCode::NOT_FOUND, page("<h2>This invite link has expired or was already used.</h2><p>Ask for a new one.</p>"));
    }
    locked_down(invite_form(&code, "", "", ""))
}

#[derive(Deserialize)]
struct InviteForm {
    #[serde(default)]
    name: String,
    login: String,
    password: String,
    password2: String,
}

/// `POST /invite/{code}` — make the account.
async fn redeem(State(app): State<App>, Path(code): Path<String>, Form(f): Form<InviteForm>) -> Response {
    let code = clean(&code);
    let login = f.login.trim().to_lowercase();
    let again = |note: &str| {
        let note = format!("<p style='color:#b00'>{}</p>", esc(note));
        status(StatusCode::BAD_REQUEST, invite_form(&code, &login, &f.name, &note))
    };
    if f.password != f.password2 {
        return again("The two passwords differ.");
    }
    let result = app.world.registry.lock().unwrap().redeem_invite(&code, &login, &f.name, &f.password);
    match result {
        Ok(a) => locked_down(page(&format!(
            "<h2>Welcome, {}.</h2><p>Your account is ready. To sign in, open this server in the nectere app (or run \
             <code>nexus auth login --url {}</code>) and use the login <b>{}</b>.</p>",
            esc(&a.name),
            esc(&app.base),
            esc(&a.login)
        ))),
        Err(why) => again(why),
    }
}

fn owner_only(app: &App, headers: &HeaderMap) -> Result<(), Response> {
    let Some(acct) = account(app, headers) else {
        return Err(unauthenticated());
    };
    if acct.lock().unwrap().account.role != "owner" {
        return Err(api_error(StatusCode::FORBIDDEN, "owner_only", "only the server's owner can do this"));
    }
    Ok(())
}

/// `POST /nectere/v1/invites` (owner) — a one-time invite link, valid for 7 days.
async fn create_invite(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Err(r) = owner_only(&app, &headers) {
        return r;
    }
    let (code, expires) = app.world.registry.lock().unwrap().create_invite(OWNER_ID);
    (
        StatusCode::CREATED,
        Json(json!({
            "url": format!("{}/invite/{code}", app.base.trim_end_matches('/')),
            "expiresAt": humantime::format_rfc3339_seconds(expires).to_string(),
        })),
    )
        .into_response()
}

/// `GET /nectere/v1/accounts` (owner) — everyone on the server.
async fn list_accounts(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Err(r) = owner_only(&app, &headers) {
        return r;
    }
    let reg = app.world.registry.lock().unwrap();
    let accounts: Vec<Value> = reg
        .accounts
        .values()
        .map(|a| {
            json!({ "id": a.id, "login": a.login, "name": a.name, "role": a.role, "createdAt": a.created_at,
                    "hasPassword": reg.has_password(&a.id) })
        })
        .collect();
    Json(json!({ "accounts": accounts })).into_response()
}

/// `DELETE /nectere/v1/accounts/{id}` (owner) — removes a member with everything it stored.
async fn remove_account(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = owner_only(&app, &headers) {
        return r;
    }
    if id == OWNER_ID {
        return api_error(StatusCode::CONFLICT, "owner_account", "the owner's account cannot be removed");
    }
    if !app.world.registry.lock().unwrap().accounts.contains_key(&id) {
        return api_error(StatusCode::NOT_FOUND, "account_not_found", "no such account");
    }
    app.world.remove(&id);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct PasswordReq {
    password: String,
}

/// `PUT /nectere/v1/password` — sets the caller's own password.
async fn set_password(State(app): State<App>, headers: HeaderMap, Json(req): Json<PasswordReq>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let id = acct.lock().unwrap().account.id.clone();
    match app.world.registry.lock().unwrap().set_password(&id, &req.password) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(why) => api_error(StatusCode::BAD_REQUEST, "invalid_password", why),
    }
}
