//! 开放面的 OpenAPI 3.1 清单（**唯一真源**）。
//!
//! 控制台的「接口定义」页直接渲染这份文档，不在前端维护第二份路径表；
//! 路由与这里的 `paths` 由测试 `openapi_matches_the_open_router` 钉住。
//!
//! 管理面（`/api/*`）**不**出现在这里：它是控制台自己的 plumbing，不是对外契约。

use serde_json::{Value, json};

/// 没配对外基址时给调用方的占位符（与文档 §4.1 一致）。
pub const PLACEHOLDER_BASE: &str = "https://<开放面地址>";

/// 一个可选的 target（云 / 地域端点）。OpenAPI 用它的名字生成有限枚举。
#[derive(Debug, Clone)]
pub struct TargetOption {
    pub name: String,
}

pub fn open_surface(version: &str, base_url: Option<&str>, targets: &[TargetOption]) -> Value {
    let server = base_url
        .filter(|url| !url.trim().is_empty())
        .unwrap_or(PLACEHOLDER_BASE);

    let target_parameter = if targets.is_empty() {
        None
    } else {
        let names: Vec<&str> = targets.iter().map(|target| target.name.as_str()).collect();
        Some(json!({
            "name": "target",
            "in": "query",
            "required": false,
            "schema": { "type": "string", "enum": names },
            "description": "目标端名称；省略时返回全部 target。"
        }))
    };
    let mut downloads_parameters = vec![
        json!({
            "name": "component",
            "in": "path",
            "required": true,
            "schema": { "type": "string", "minLength": 1 }
        }),
        json!({
            "name": "version",
            "in": "query",
            "required": false,
            "schema": { "type": "string" },
            "description": "省略时取最近一次分发，或 hub_object 的最新版本"
        }),
    ];
    if let Some(parameter) = target_parameter {
        downloads_parameters.push(parameter);
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "wist-hub open API",
            "version": version,
            "description": "制品 / 镜像分发控制面的**开放面**：站点与安装脚本用。\
                令牌由 wist-cred 签发，只检查角色（download）。",
        },
        "servers": [{ "url": server }],
        "security": [{ "bearer": [] }],
        "paths": {
            "/open/v1/version": {
                "get": {
                    "summary": "开放面版本（匿名）",
                    "description": "只证明 listener / 路由 / TLS 可达，不返回任何业务数据。",
                    "security": [],
                    "responses": {
                        "200": { "description": "服务名 / 版本 / 面名" }
                    }
                }
            },
            "/open/v1/openapi.json": {
                "get": {
                    "summary": "开放面 OpenAPI 文档（匿名）",
                    "description": "机器可读的接口契约；无需令牌，供 AI / 客户端生成阅读。",
                    "security": [],
                    "responses": {
                        "200": { "description": "OpenAPI 3.1 文档" }
                    }
                }
            },
            "/open/v1/meta": {
                "get": {
                    "summary": "开放面自述",
                    "description": "方法 / 路径 / 鉴权要求；不包含管理面接口。",
                    "responses": {
                        "200": { "description": "自述" },
                        "401": { "description": "缺少 / 无效 / 过期 / 撤销的令牌" },
                        "403": { "description": "令牌有效但缺少 download 角色" }
                    }
                }
            },
            "/open/v1/components/{component}/downloads": {
                "get": {
                    "summary": "组件下载地址（可按 target 选云 / 地域）",
                    "description": "镜像引用 + Release 包预签名 URL。",
                    "parameters": downloads_parameters,
                    "responses": {
                        "200": { "description": "下载地址；签名 URL 300s 过期" },
                        "400": { "description": "缺少版本且无可用记录" },
                        "401": { "description": "缺少 / 无效令牌" },
                        "403": { "description": "缺少 download 权限" },
                        "404": { "description": "组件或 target 不存在" },
                        "500": { "description": "账本不可用" }
                    }
                }
            },
            "/open/v1/download/{component}/{version}/{file}": {
                "get": {
                    "summary": "稳定下载入口",
                    "description": "现签一个短时 URL 并 302；预签名 URL 过期前可直接下载，不带令牌。",
                    "parameters": [
                        {
                            "name": "component",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string", "minLength": 1 }
                        },
                        {
                            "name": "version",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string", "minLength": 1 }
                        },
                        {
                            "name": "file",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string", "minLength": 1 }
                        },
                        {
                            "name": "storage",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "302": { "description": "Location: 现签的 GET URL" },
                        "401": { "description": "缺少 / 无效令牌" },
                        "403": { "description": "缺少角色" },
                        "404": { "description": "对象不存在，或组件不在授权范围" }
                    }
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearer": { "type": "http", "scheme": "bearer", "bearerFormat": "wcr_…" }
            }
        }
    })
}

/// 清单里声明的方法 + 路径，供一致性测试用。
pub fn declared_routes() -> Vec<(String, String)> {
    let spec = open_surface("0", None, &[]);
    let mut routes = Vec::new();
    if let Some(paths) = spec["paths"].as_object() {
        for (path, item) in paths {
            if let Some(methods) = item.as_object() {
                for method in methods.keys() {
                    routes.push((method.to_uppercase(), path.clone()));
                }
            }
        }
    }
    routes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameters(targets: &[TargetOption]) -> Vec<Value> {
        let spec = open_surface("0", None, targets);
        spec["paths"]["/open/v1/components/{component}/downloads"]["get"]["parameters"]
            .as_array()
            .expect("parameters")
            .clone()
    }

    #[test]
    fn target_is_a_finite_enum_of_configured_names() {
        let targets = [
            TargetOption {
                name: "txc-cn".to_string(),
            },
            TargetOption {
                name: "ali-cn".to_string(),
            },
        ];
        let parameters = parameters(&targets);
        let target = parameters
            .iter()
            .find(|parameter| parameter["name"] == "target")
            .expect("target parameter");
        assert_eq!(target["schema"]["enum"], json!(["txc-cn", "ali-cn"]));
        let description = target["description"].as_str().expect("description");
        assert!(!description.contains("txc-cn"), "{description}");
    }

    #[test]
    fn downloads_docs_stay_concise() {
        let targets = [TargetOption {
            name: "txc-cn".to_string(),
        }];
        let spec = open_surface("0", None, &targets);
        let operation = &spec["paths"]["/open/v1/components/{component}/downloads"]["get"];
        let target = operation["parameters"]
            .as_array()
            .expect("parameters")
            .iter()
            .find(|parameter| parameter["name"] == "target")
            .expect("target parameter");
        assert_eq!(target["description"], "目标端名称；省略时返回全部 target。");
        let responses = operation["responses"].as_object().expect("responses");
        for status in ["200", "400", "401", "403", "404", "500"] {
            let description = responses[status]["description"]
                .as_str()
                .expect("response description");
            assert!(description.chars().count() <= 24, "{status}: {description}");
        }
    }

    #[test]
    fn expires_is_not_a_client_input() {
        let spec = open_surface("0", None, &[]);
        for path in [
            "/open/v1/components/{component}/downloads",
            "/open/v1/download/{component}/{version}/{file}",
        ] {
            let parameters = spec["paths"][path]["get"]["parameters"]
                .as_array()
                .expect("parameters");
            assert!(
                parameters
                    .iter()
                    .all(|parameter| parameter["name"] != "expires"),
                "{path}: {parameters:?}"
            );
        }
    }

    #[test]
    fn no_targets_means_no_target_parameter() {
        let parameters = parameters(&[]);
        assert!(
            parameters
                .iter()
                .all(|parameter| parameter["name"] != "target"),
            "{parameters:?}"
        );
    }
}
