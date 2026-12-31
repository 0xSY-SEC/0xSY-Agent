//! 本地模拟 HTTP 服务（仅测试使用），不访问任何真实外部接口。

use axum::body::Body;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::Response;
use axum::Router;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub(crate) struct MockRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl MockRequest {
    pub(crate) fn query_value(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == lower)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct MockReply {
    pub status: u16,
    pub body: String,
    pub headers: Vec<(String, String)>,
}

impl MockReply {
    pub(crate) fn json(body: impl Into<String>) -> Self {
        Self { status: 200, body: body.into(), headers: Vec::new() }
    }

    pub(crate) fn status(status: u16, body: impl Into<String>) -> Self {
        Self { status, body: body.into(), headers: Vec::new() }
    }

    pub(crate) fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

pub(crate) struct MockServer {
    pub base: String,
    requests: Arc<Mutex<Vec<MockRequest>>>,
    handle: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockServer {
    pub(crate) fn requests(&self) -> Vec<MockRequest> {
        self.requests.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn request_count(&self) -> usize {
        self.requests.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

/// 启动一个监听 127.0.0.1 随机端口的模拟服务。`handler` 返回状态码、响应体与响应头。
pub(crate) async fn start_mock<F>(handler: F) -> MockServer
where
    F: Fn(&MockRequest) -> MockReply + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests: Arc<Mutex<Vec<MockRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let recs = Arc::clone(&requests);
    let handler = Arc::new(handler);

    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: String| {
            let recs = Arc::clone(&recs);
            let handler = Arc::clone(&handler);
            async move {
                let header_vec: Vec<(String, String)> = headers
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_string(),
                        )
                    })
                    .collect();
                let query: Vec<(String, String)> =
                    url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                let req = MockRequest {
                    method: method.as_str().to_string(),
                    path: uri.path().to_string(),
                    query,
                    headers: header_vec,
                    body: body.clone(),
                };
                recs.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(req.clone());
                let reply = handler(&req);
                let mut builder = Response::builder()
                    .status(StatusCode::from_u16(reply.status).unwrap_or(StatusCode::OK))
                    .header(header::CONTENT_TYPE, "application/json");
                for (name, value) in &reply.headers {
                    builder = builder.header(name.as_str(), value.as_str());
                }
                builder.body(Body::from(reply.body)).unwrap()
            }
        },
    );

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    MockServer { base: format!("http://{addr}"), requests, handle }
}

/// 测试用策略：允许访问本地回环地址上的模拟服务（仍拦截云元数据等）。
pub(crate) fn local_policy() -> crate::browser::policy::BrowserPolicyConfig {
    crate::browser::policy::BrowserPolicyConfig {
        block_private: false,
        ..Default::default()
    }
}

/// 写入配置文件（必要时创建父目录）。
pub(crate) fn write_settings_file(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

/// 生成包含单个测绘平台 Key 字段的 settings.json 内容。
pub(crate) fn settings_json_with_key(field: &str, key: &str) -> String {
    serde_json::json!({ field: key }).to_string()
}

/// 创建隔离的动态配置来源（用户配置与项目配置都指向 TempDir 内的文件，环境变量映射为空，
/// 不读写真实用户目录），返回 (source, 项目配置文件路径)。
pub(crate) fn hot_settings_source(
    dir: &crate::agents::testing::TempDir,
) -> (Arc<crate::assets::ce_sources::CeSettingsSource>, std::path::PathBuf) {
    let user_path = dir.path().join("user-settings.json");
    let project_path = dir.path().join("project-settings.json");
    let source = crate::assets::ce_sources::CeSettingsSource::new(dir.path())
        .with_user_settings_path(&user_path)
        .with_project_settings_path(&project_path)
        .with_env_map(std::collections::HashMap::new());
    (Arc::new(source), project_path)
}
