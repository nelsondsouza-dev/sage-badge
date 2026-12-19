//! The owner sign-in page.

use super::escape_html;

pub fn render_login_html(message: Option<&str>) -> String {
    render_login_html_inner(message, None)
}

pub fn render_login_html_authorize(
    message: Option<&str>,
    door: &str,
    return_to: &str,
    state: &str,
) -> String {
    render_login_html_inner(message, Some((door, return_to, state)))
}

fn render_login_html_inner(message: Option<&str>, authorize: Option<(&str, &str, &str)>) -> String {
    let banner = match message {
        Some(message) => format!(r#"<p role="status">{}</p>"#, escape_html(message)),
        None => String::new(),
    };
    let authorize_fields = match authorize {
        Some((door, return_to, state)) => format!(
            r#"<input type="hidden" name="door" value="{}"><input type="hidden" name="return_to" value="{}"><input type="hidden" name="state" value="{}">"#,
            escape_html(door),
            escape_html(return_to),
            escape_html(state),
        ),
        None => String::new(),
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'none'"><title>Badge Office sign in</title></head>
<body><header><h1>Badge Office</h1></header><main>{banner}<section aria-labelledby="login-heading"><h2 id="login-heading">Owner login</h2><p>Sign in with a passkey assertion. Owner and chief web sessions are opened only from a registered owner device or launcher.</p><form method="post" action="/web/login"><input type="hidden" name="action" value="login">{authorize_fields}<div><label for="credential">Passkey assertion (credential)</label><textarea id="credential" name="credential" rows="4" cols="48" autocomplete="off"></textarea></div><button type="submit">Owner login</button></form></section></main></body></html>"#
    )
}
