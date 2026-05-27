//! Register slash commands at startup.
//!
//! Discord upserts commands by name within `PUT /applications/{app_id}/commands`.
//! Safe to call every boot.

#![allow(dead_code)] // Called from main.rs in Task 10.

use crate::commands;
use std::sync::Arc;
use twilight_http::Client;
use twilight_http::request::Request;
use twilight_http::response::marker::EmptyBody;
use twilight_http::routing::Route;
use twilight_model::id::{Id, marker::ApplicationMarker};

#[derive(Debug, thiserror::Error)]
pub enum RegistrarError {
    #[error("discord api: {0}")]
    Api(String),
}

pub async fn register_all(
    http: &Arc<Client>,
    application_id: Id<ApplicationMarker>,
) -> Result<(), RegistrarError> {
    let cmds = commands::all_commands();

    // We deliberately avoid `client.interaction(app_id).set_global_commands(&[...])`
    // because it takes twilight's heavy `Command` struct (with options, version, etc.).
    // Instead we build the raw `Request` ourselves using `Route::SetGlobalCommands`,
    // and feed our slim `CommandDef` array as the JSON body. `Client::request` handles
    // auth, URL prefixing, and proxy transport — so the proxy-stub test pattern works.
    // `Route::SetGlobalCommands` already declares `Method::Put`.
    let request = Request::builder(&Route::SetGlobalCommands {
        application_id: application_id.get(),
    })
    .json(&cmds)
    .build()
    .map_err(|e| RegistrarError::Api(format!("build request: {e}")))?;

    http.request::<EmptyBody>(request)
        .await
        .map_err(|e| RegistrarError::Api(e.to_string()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, response::Json, routing::put};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn register_all_puts_to_applications_commands() {
        let captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let cap = captured.clone();
        let app = Router::new().route(
            "/api/v10/applications/{app_id}/commands",
            put(move |_path: axum::extract::Path<String>, Json(body): Json<Value>| {
                let cap = cap.clone();
                async move {
                    *cap.lock().unwrap() = Some(body);
                    Json(json!([]))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let http = Arc::new(
            Client::builder()
                .token("Bot test-token".into())
                .proxy(format!("127.0.0.1:{}", addr.port()), true)
                .ratelimiter(None)
                .build(),
        );

        register_all(&http, Id::new(123)).await.unwrap();
        let body = captured.lock().unwrap().clone().expect("PUT was called");
        let arr = body.as_array().expect("body is an array");
        assert_eq!(arr.len(), 4);
        let names: Vec<&str> = arr.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"verify"));
        assert!(names.contains(&"configure"));
    }
}
