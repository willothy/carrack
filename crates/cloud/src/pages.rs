//! The cloud's server-rendered pages: sign-in and its outcomes. Plain HTML
//! and one stylesheet in the dashboard's theme (its colors, radius, and
//! type), light and dark, with visible focus, labelled fields, and errors
//! announced to screen readers.

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use carrack_core::identity::avatar_seed;
use carrack_oidc::random_secret;

/// Escapes text for HTML content and attribute values.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
:root {
  color-scheme: light dark;
  --radius: 0.5rem;
  --background: oklch(0.985 0.002 260);
  --foreground: oklch(0.21 0.01 260);
  --card: oklch(1 0 0);
  --primary: oklch(0.52 0.16 258);
  --primary-foreground: oklch(0.99 0 0);
  --muted: oklch(0.965 0.003 260);
  --muted-foreground: oklch(0.5 0.012 260);
  --destructive: oklch(0.55 0.19 25);
  --border: oklch(0.915 0.005 260);
  --input: oklch(0.87 0.007 260);
  --ring: oklch(0.52 0.16 258);
}
@media (prefers-color-scheme: dark) {
  :root {
    --background: oklch(0.17 0.006 260);
    --foreground: oklch(0.95 0.004 260);
    --card: oklch(0.2 0.007 260);
    --primary: oklch(0.62 0.15 258);
    --muted: oklch(0.225 0.007 260);
    --muted-foreground: oklch(0.7 0.01 260);
    --destructive: oklch(0.68 0.17 25);
    --border: oklch(0.27 0.008 260);
    --input: oklch(0.33 0.01 260);
    --ring: oklch(0.62 0.15 258);
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; min-height: 100dvh; display: grid; place-items: center; padding: 1.5rem;
  background: var(--background); color: var(--foreground);
  font: 14px/1.5 'Geist Variable', ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif;
}
main { width: 100%; max-width: 380px; display: flex; flex-direction: column; gap: 1.5rem; }
header { display: flex; flex-direction: column; align-items: center; gap: 0.75rem; text-align: center; }
h1 { margin: 0; font-size: 1.125rem; font-weight: 600; letter-spacing: -0.015em; }
.sub { margin: 0.25rem 0 0; color: var(--muted-foreground); font-size: 0.8125rem; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: calc(var(--radius) * 1.4); padding: 1.25rem; display: flex; flex-direction: column; gap: 1rem; }
form { display: flex; flex-direction: column; gap: 0.5rem; margin: 0; }
label { font-weight: 500; }
.hint { color: var(--muted-foreground); font-size: 0.8125rem; margin: 0; }
input {
  font: inherit; color: inherit; background: transparent; height: 2.25rem; padding: 0 0.75rem;
  border: 1px solid var(--input); border-radius: var(--radius);
}
.button {
  font: inherit; font-weight: 500; height: 2.25rem; padding: 0 0.875rem; border-radius: var(--radius); cursor: pointer;
  display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem; text-decoration: none;
  border: 1px solid var(--border); background: var(--card); color: var(--foreground);
  transition: background-color 150ms cubic-bezier(0.23, 1, 0.32, 1);
}
.button:hover { background: var(--muted); }
.primary { background: var(--primary); border-color: var(--primary); color: var(--primary-foreground); }
.primary:hover { background: color-mix(in oklch, var(--primary) 90%, black); }
:is(input, .button, a):focus-visible { outline: 2px solid var(--ring); outline-offset: 2px; }
.or { display: flex; align-items: center; gap: 0.75rem; color: var(--muted-foreground); font-size: 0.75rem; }
.or::before, .or::after { content: ""; flex: 1; height: 1px; background: var(--border); }
.alert { border: 1px solid var(--destructive); color: var(--destructive); border-radius: var(--radius); padding: 0.5rem 0.75rem; margin: 0; }
.codes { display: grid; grid-template-columns: 1fr 1fr; gap: 0.25rem 1rem; margin: 0; padding: 0.75rem; list-style: none; font: 13px/1.6 'Geist Mono Variable', ui-monospace, monospace; background: var(--muted); border-radius: var(--radius); }
[hidden] { display: none !important; }
.who { display: flex; align-items: center; justify-content: center; gap: 0.5rem; margin: 0; color: var(--muted-foreground); }
.avatar { display: inline-flex; width: 28px; height: 28px; flex: none; }
.avatar img { display: block; }
.note { border: 1px solid var(--border); background: var(--card); border-radius: var(--radius); padding: 0.5rem 0.75rem; margin: 0; text-align: center; color: var(--muted-foreground); }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
"#;

/// What the WebAuthn pages share: base64url conversion of the options
/// webauthn-rs sends and the credentials it takes, and JSON posts to the
/// cloud that throw its error message.
const WEBAUTHN_JS: &str = r#"
const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function postJson(url, body) {
  const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), credentials: 'same-origin' });
  const json = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error((json.error && json.error.message) || 'Something went wrong. Try again.');
  return json;
}
function showError(message) {
  const alert = document.getElementById('webauthn-error');
  alert.textContent = message;
  alert.hidden = false;
}
"#;

const MARK: &str = r#"<svg width="32" height="32" viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" rx="6" fill="currentColor"/><path d="M6 18V8.5L12 5l6 3.5V18M9 18v-6h6v6" fill="none" stroke="var(--background)" stroke-width="1.8" stroke-linejoin="round"/></svg>"#;

/// blobatar's core, served at `BLOBATAR_PATH` for the pages' avatars (see
/// `identity`). The dashboard renders the same library from the same ids.
const BLOBATAR_JS: &str = include_str!("../assets/blobatar.js");
pub const BLOBATAR_PATH: &str = "/assets/blobatar-2.7.0.js";

/// `GET BLOBATAR_PATH`.
pub async fn blobatar_js() -> Response {
    let mut response = BLOBATAR_JS.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/javascript; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// The avatar of the cloud user `user_id`: a blobatar seeded like on every
/// server linked to the cloud (`carrack_core::identity::avatar_seed` of the
/// subject, which is the user id), drawn by a module script the page adds.
pub fn avatar(user_id: &str) -> String {
    format!(r#"<span class="avatar" data-blobatar="{}" aria-hidden="true"></span>"#, avatar_seed(user_id))
}

/// Who a page is for: their avatar and email.
pub fn identity(user_id: &str, email: &str) -> String {
    format!(r#"<p class="who">{}<span>{}</span></p>"#, avatar(user_id), escape(email))
}

/// A whole page: `heading` over `body` (trusted HTML), whose forms post
/// only to the cloud itself.
pub fn page(status: StatusCode, title: &str, heading: &str, subtitle: Option<&str>, body: &str) -> Response {
    scripted(status, title, heading, subtitle, body, None, &[])
}

/// `value` as a JavaScript string literal that is safe inside a `<script>`
/// element: JSON, with `<`, `>`, `&`, U+2028 and U+2029 escaped so that no
/// value can close the element or start markup.
pub fn script_string(value: &str) -> String {
    serde_json::to_string(value)
        .expect("a string")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// A page that runs `script` (trusted), which may call the cloud itself
/// (WebAuthn ceremonies). Its forms may post to the cloud and, through the
/// cloud's redirects, land on `form_targets` (origins such as the OAuth
/// client a sign-in returns to).
pub fn scripted(
    status: StatusCode,
    title: &str,
    heading: &str,
    subtitle: Option<&str>,
    body: &str,
    script: Option<&str>,
    form_targets: &[String],
) -> Response {
    let nonce = random_secret();
    let avatars = body.contains("data-blobatar");
    let subtitle = subtitle.map(|s| format!(r#"<p class="sub">{}</p>"#, escape(s))).unwrap_or_default();
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin">
<title>{title} · Carrack</title>
<style nonce="{nonce}">{STYLE}</style>
</head>
<body>
<main>
<header>{MARK}<div><h1>{heading}</h1>{subtitle}</div></header>
{body}
</main>
{script}{avatars}
</body>
</html>"#,
        title = escape(title),
        heading = escape(heading),
        script = script.map(|js| format!(r#"<script nonce="{nonce}">{WEBAUTHN_JS}{js}</script>"#)).unwrap_or_default(),
        avatars = if avatars {
            format!(
                r#"<script type="module" nonce="{nonce}">import {{ blobatar }} from '{BLOBATAR_PATH}';
for (const el of document.querySelectorAll('[data-blobatar]')) {{
  const img = new Image(28, 28);
  img.alt = '';
  img.src = 'data:image/svg+xml,' + encodeURIComponent(blobatar(el.dataset.blobatar));
  el.append(img);
}}</script>"#
            )
        } else {
            String::new()
        },
    );
    // The avatars' module imports blobatar from the cloud itself.
    let scripts = match (script.is_some(), avatars) {
        (false, false) => String::new(),
        (true, false) => format!("script-src 'nonce-{nonce}'; connect-src 'self'; "),
        (false, true) => format!("script-src 'nonce-{nonce}' 'self'; "),
        (true, true) => format!("script-src 'nonce-{nonce}' 'self'; connect-src 'self'; "),
    };
    let targets: String = form_targets.iter().map(|origin| format!(" {origin}")).collect();
    let csp = format!(
        "default-src 'none'; {scripts}style-src 'nonce-{nonce}'; img-src 'self' data:; form-action 'self'{targets}; \
         frame-ancestors 'none'; base-uri 'none'"
    );
    let mut response = (status, Html(html)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_str(&csp).expect("a valid header"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// A page saying what went wrong, with a way back to sign-in.
pub fn error(status: StatusCode, message: &str) -> Response {
    let body = format!(
        r#"<div class="card"><p class="alert" role="alert">{}</p><a class="button" href="/login">Back to sign-in</a></div>"#,
        escape(message)
    );
    page(status, "Sign-in problem", "Something went wrong", None, &body)
}

/// A page with a message and no further action.
pub fn notice(title: &str, heading: &str, message: &str) -> Response {
    let body = format!(r#"<div class="card"><p role="status" class="hint">{}</p></div>"#, escape(message));
    page(StatusCode::OK, title, heading, None, &body)
}
