//! Discord role-grant action with bot-role-hierarchy validation.
//!
//! Wraps twilight-http calls so a successful verification can grant the
//! configured role to a user, after first checking the bot's own role
//! position is strictly higher than the target role. The hierarchy check
//! mirrors Discord's own permission rule and provides a precise error
//! when the bot lacks the position required for the grant.

#![allow(dead_code)]

use std::sync::Arc;

use twilight_http::Client;
use twilight_http::error::ErrorType;
use twilight_model::id::Id;
use twilight_model::id::marker::{GuildMarker, RoleMarker, UserMarker};

/// Outcome categories for a role-grant attempt.
#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    /// Bot's top role is not strictly above the target role.
    #[error("bot role position not high enough to grant target role")]
    InsufficientPermissions,
    /// Target user is not a member of the guild (404).
    #[error("user is not a member of the guild")]
    UserNotMember,
    /// Any other twilight-http failure (HTTP/transport/Discord API error).
    #[error("discord api error: {0}")]
    Api(String),
}

/// All inputs needed to grant a role to a guild member.
#[derive(Clone, Debug)]
pub struct ActionContext {
    pub guild_id: Id<GuildMarker>,
    pub user_id: Id<UserMarker>,
    pub role_id: Id<RoleMarker>,
}

/// Grant the configured role to the user.
///
/// Pre-flight role-hierarchy validation is the caller's responsibility
/// (`validate_role_hierarchy`); this function only issues the PUT and
/// maps the twilight error categories.
pub async fn grant_role(http: &Arc<Client>, ctx: &ActionContext) -> Result<(), ActionError> {
    let result = http
        .add_guild_member_role(ctx.guild_id, ctx.user_id, ctx.role_id)
        .await;
    match result {
        Ok(_) => Ok(()),
        Err(err) => Err(map_error(&err)),
    }
}

/// Validate the bot's highest role is strictly above `role_id` in the
/// guild's role hierarchy. Returns `Ok(())` on success,
/// `InsufficientPermissions` on hierarchy violation, and `Api` on any
/// fetch failure.
pub async fn validate_role_hierarchy(
    http: &Arc<Client>,
    guild_id: Id<GuildMarker>,
    role_id: Id<RoleMarker>,
    bot_user_id: Id<UserMarker>,
) -> Result<(), ActionError> {
    let roles_resp = http
        .roles(guild_id)
        .await
        .map_err(|e| ActionError::Api(format!("fetch roles: {e}")))?;
    let roles = roles_resp
        .models()
        .await
        .map_err(|e| ActionError::Api(format!("decode roles: {e}")))?;

    let member_resp = http
        .guild_member(guild_id, bot_user_id)
        .await
        .map_err(|e| ActionError::Api(format!("fetch bot member: {e}")))?;
    let bot_member = member_resp
        .model()
        .await
        .map_err(|e| ActionError::Api(format!("decode bot member: {e}")))?;

    // Target role position.
    let target_pos = roles
        .iter()
        .find(|r| r.id == role_id)
        .map(|r| r.position)
        .ok_or_else(|| ActionError::Api(format!("target role {role_id} not found in guild")))?;

    // Bot's highest role position (across roles assigned to bot member).
    let bot_top_pos = roles
        .iter()
        .filter(|r| bot_member.roles.contains(&r.id))
        .map(|r| r.position)
        .max()
        .unwrap_or(0);

    if bot_top_pos > target_pos {
        Ok(())
    } else {
        Err(ActionError::InsufficientPermissions)
    }
}

fn map_error(err: &twilight_http::Error) -> ActionError {
    match err.kind() {
        ErrorType::Response { status, .. } => {
            let code = status.get();
            match code {
                403 => ActionError::InsufficientPermissions,
                404 => ActionError::UserNotMember,
                _ => ActionError::Api(format!("status {code}")),
            }
        }
        _ => ActionError::Api(format!("{err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Json};
    use axum::routing::{get, put};
    use serde_json::json;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Shared test state — records PUT role-grant calls made against
    /// the axum stub so a test can assert the bot issued the right
    /// (guild,user,role) triple.
    #[derive(Default)]
    struct CapturedCalls {
        granted: Vec<(u64, u64, u64)>,
    }

    type SharedState = Arc<Mutex<CapturedCalls>>;

    async fn put_role_handler(
        State(state): State<SharedState>,
        Path((gid, uid, rid)): Path<(u64, u64, u64)>,
    ) -> impl IntoResponse {
        state.lock().unwrap().granted.push((gid, uid, rid));
        StatusCode::NO_CONTENT
    }

    async fn put_role_forbidden_handler(
        Path((_gid, _uid, _rid)): Path<(u64, u64, u64)>,
    ) -> impl IntoResponse {
        (
            StatusCode::FORBIDDEN,
            Json(json!({"code": 50013, "message": "Missing Permissions"})),
        )
    }

    async fn put_role_not_found_handler(
        Path((_gid, _uid, _rid)): Path<(u64, u64, u64)>,
    ) -> impl IntoResponse {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"code": 10007, "message": "Unknown Member"})),
        )
    }

    async fn get_roles_handler(Path(_gid): Path<u64>) -> impl IntoResponse {
        Json(json!([
            role_json(100, "@everyone", 0),
            role_json(200, "user", 1),
            role_json(300, "bot", 5),
            role_json(400, "above-bot", 10),
        ]))
    }

    async fn get_member_handler(Path((_gid, _uid)): Path<(u64, u64)>) -> impl IntoResponse {
        Json(member_json(&[300]))
    }

    fn role_json(id: u64, name: &str, position: i64) -> serde_json::Value {
        json!({
            "id": id.to_string(),
            "name": name,
            "color": 0,
            "colors": { "primary_color": 0, "secondary_color": null, "tertiary_color": null },
            "hoist": false,
            "managed": false,
            "mentionable": false,
            "permissions": "0",
            "position": position,
            "flags": 0,
        })
    }

    fn member_json(role_ids: &[u64]) -> serde_json::Value {
        let roles: Vec<String> = role_ids.iter().map(u64::to_string).collect();
        json!({
            "communication_disabled_until": null,
            "deaf": false,
            "flags": 0,
            "joined_at": "2024-01-01T00:00:00.000000+00:00",
            "mute": false,
            "nick": null,
            "pending": false,
            "roles": roles,
            "user": {
                "id": "999",
                "username": "bot",
                "discriminator": "0001",
                "global_name": null,
                "avatar": null,
                "bot": true,
            }
        })
    }

    async fn bind_axum(app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind 127.0.0.1");
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, handle)
    }

    fn make_client(addr: SocketAddr) -> Arc<Client> {
        Arc::new(
            Client::builder()
                .token("Bot fake-token".to_owned())
                .proxy(format!("{addr}"), true)
                .ratelimiter(None)
                .build(),
        )
    }

    #[tokio::test]
    async fn grant_role_records_put_to_correct_route_on_success() {
        let state: SharedState = Arc::new(Mutex::new(CapturedCalls::default()));
        let app = Router::new()
            .route(
                "/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}",
                put(put_role_handler),
            )
            .with_state(state.clone());
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        let ctx = ActionContext {
            guild_id: Id::new(11),
            user_id: Id::new(22),
            role_id: Id::new(33),
        };
        grant_role(&client, &ctx).await.expect("grant ok");
        let calls = state.lock().unwrap().granted.clone();
        assert_eq!(calls, vec![(11, 22, 33)]);
        handle.abort();
    }

    #[tokio::test]
    async fn grant_role_maps_403_to_insufficient_permissions() {
        let app = Router::new().route(
            "/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}",
            put(put_role_forbidden_handler),
        );
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        let ctx = ActionContext {
            guild_id: Id::new(1),
            user_id: Id::new(2),
            role_id: Id::new(3),
        };
        let err = grant_role(&client, &ctx).await.expect_err("must fail");
        assert!(
            matches!(err, ActionError::InsufficientPermissions),
            "got {err:?}"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn grant_role_maps_404_to_user_not_member() {
        let app = Router::new().route(
            "/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}",
            put(put_role_not_found_handler),
        );
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        let ctx = ActionContext {
            guild_id: Id::new(1),
            user_id: Id::new(2),
            role_id: Id::new(3),
        };
        let err = grant_role(&client, &ctx).await.expect_err("must fail");
        assert!(matches!(err, ActionError::UserNotMember), "got {err:?}");
        handle.abort();
    }

    #[tokio::test]
    async fn validate_role_hierarchy_rejects_when_target_above_bot() {
        // bot top position is 5 ("bot" role 300); target is 10 ("above-bot" 400).
        let app = Router::new()
            .route("/api/v10/guilds/{guild_id}/roles", get(get_roles_handler))
            .route(
                "/api/v10/guilds/{guild_id}/members/{user_id}",
                get(get_member_handler),
            );
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        let err = validate_role_hierarchy(&client, Id::new(1), Id::new(400), Id::new(999))
            .await
            .expect_err("must fail");
        assert!(
            matches!(err, ActionError::InsufficientPermissions),
            "got {err:?}"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn validate_role_hierarchy_accepts_when_bot_above_target() {
        // bot top is 5; target is 1 ("user" 200) — bot is strictly above.
        let app = Router::new()
            .route("/api/v10/guilds/{guild_id}/roles", get(get_roles_handler))
            .route(
                "/api/v10/guilds/{guild_id}/members/{user_id}",
                get(get_member_handler),
            );
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        validate_role_hierarchy(&client, Id::new(1), Id::new(200), Id::new(999))
            .await
            .expect("hierarchy ok");
        handle.abort();
    }

    #[tokio::test]
    async fn validate_role_hierarchy_rejects_equal_position() {
        // Stub returns target at position 5 — equal to bot top; must NOT grant.
        async fn equal_roles(Path(_g): Path<u64>) -> impl IntoResponse {
            Json(json!([
                role_json(100, "@everyone", 0),
                role_json(300, "bot", 5),
                role_json(400, "tie", 5),
            ]))
        }
        let app = Router::new()
            .route("/api/v10/guilds/{guild_id}/roles", get(equal_roles))
            .route(
                "/api/v10/guilds/{guild_id}/members/{user_id}",
                get(get_member_handler),
            );
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        let err = validate_role_hierarchy(&client, Id::new(1), Id::new(400), Id::new(999))
            .await
            .expect_err("equal must fail");
        assert!(
            matches!(err, ActionError::InsufficientPermissions),
            "got {err:?}"
        );
        handle.abort();
    }
}
