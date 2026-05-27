//! axum::Router builder.

use axum::{routing::get, Router};
use crate::handlers::health;

pub fn router() -> Router {
    Router::new().route("/healthz", get(health::healthz))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_route_wired() {
        let app = router();
        let resp = app
            .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
}
