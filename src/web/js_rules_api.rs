//! Shared JS sensitive-information rules catalog (same runtime file as 0xSY-Recon).

use axum::Json;
use axum::Router;
use axum::routing::get;
use serde_json::{Value, json};
use std::sync::Arc;

use super::WebState;
use crate::jsintel::secrets::{shared_rule_catalog, shared_rules_file_path};

pub fn router() -> Router<Arc<WebState>> {
    Router::new().route("/api/js-secret-rules", get(get_js_secret_rules))
}

async fn get_js_secret_rules() -> Json<Value> {
    let rules: Vec<Value> = shared_rule_catalog()
        .into_iter()
        .map(|rule| {
            json!({
                "id": rule.kind,
                "kind": rule.kind,
                "label": if rule.label.is_empty() { rule.kind.clone() } else { rule.label },
                "description": rule.description,
                "group": rule.group,
                "custom": rule.custom,
                "enabled": rule.enabled,
                "masker": rule.masker,
                "regex": rule.regex,
            })
        })
        .collect();
    Json(json!({
        "rules": rules,
        "rules_file": shared_rules_file_path().map(|path| path.to_string_lossy().to_string()),
    }))
}
