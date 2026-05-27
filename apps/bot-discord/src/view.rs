//! HTML renderer for the three browser-side response variants.

#![allow(dead_code)] // Consumed by Task 7 (callback).

use crate::errors;
use siwq_rp::BotCoreError;

pub struct Success {
    pub server_name: String,
    pub welcome_message: Option<String>,
}

pub struct ClaimsUnsatisfied {
    pub require_age_over_18: bool,
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#x27;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body>{}</body></html>",
        html_escape(title),
        body,
    )
}

pub fn render_success(s: &Success) -> String {
    let server = html_escape(&s.server_name);
    let welcome = s
        .welcome_message
        .as_deref()
        .map(|w| format!("<p>{}</p>", html_escape(w)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Verified</h1>\
         <p>You now have access in {server}.</p>\
         {welcome}",
    );
    shell("Verified", &body)
}

pub fn render_claims_unsatisfied(s: &ClaimsUnsatisfied) -> String {
    let reason = if s.require_age_over_18 {
        "the server's policy requires age over 18, which your verification did not assert"
    } else {
        "the server's policy was not satisfied by your verification"
    };
    let body = format!(
        "<h1>Verification recorded</h1>\
         <p>Your verification was recorded, but {}. No role was granted.</p>",
        html_escape(reason),
    );
    shell("Verification recorded", &body)
}

pub fn render_failure(err: &BotCoreError) -> String {
    let msg = html_escape(&errors::html_message(err));
    let body = format!("<h1>Verification failed</h1><p>{msg}</p>");
    shell("Verification failed", &body)
}

pub fn render_internal_error(reason: &str) -> String {
    let body = format!(
        "<h1>Internal error</h1>\
         <p>{}</p>\
         <p>Ask your server admin to retry, or contact support.</p>",
        html_escape(reason),
    );
    shell("Internal error", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_handles_the_five_xml_special_chars() {
        assert_eq!(html_escape("<>&'\""), "&lt;&gt;&amp;&#x27;&quot;");
    }

    #[test]
    fn success_page_mentions_server_and_access() {
        let h = render_success(&Success {
            server_name: "Acme Holders".into(),
            welcome_message: None,
        });
        assert!(h.contains("Acme Holders"));
        assert!(h.to_lowercase().contains("access") || h.to_lowercase().contains("verified"));
    }

    #[test]
    fn success_page_escapes_hostile_welcome_and_server_name() {
        let h = render_success(&Success {
            server_name: "<server>".into(),
            welcome_message: Some("<script>alert(1)</script>".into()),
        });
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(!h.contains("<server>"));
        assert!(h.contains("&lt;server&gt;"));
    }

    #[test]
    fn claims_unsatisfied_page_explains_age_requirement() {
        let h = render_claims_unsatisfied(&ClaimsUnsatisfied { require_age_over_18: true });
        assert!(h.to_lowercase().contains("age"));
    }

    #[test]
    fn failure_page_carries_the_error_text() {
        let err = BotCoreError::IdpRejected { kind: "state install mismatch".into() };
        let h = render_failure(&err);
        assert!(h.contains("state install mismatch"));
    }

    #[test]
    fn internal_error_page_escapes_hostile_reason() {
        let h = render_internal_error("<img src=x onerror=alert(1)>");
        assert!(!h.contains("<img"));
        assert!(h.contains("&lt;img"));
        assert!(h.contains("Internal error"));
    }
}
