//! 开放面的 OpenAPI 3.1 清单（**唯一真源**）。
//!
//! 控制台的「接口定义」页直接渲染这份文档，不在前端维护第二份路径表；
//! 路由与这里的 `paths` 由测试 `openapi_matches_the_open_router` 钉住。
//!
//! 管理面（`/api/*`）**不**出现在这里：它是控制台自己的 plumbing，不是对外契约。

use serde_json::{Value, json};

/// 没配对外基址时给调用方的占位符（与文档 §4.1 一致）。
pub const PLACEHOLDER_BASE: &str = "https://<开放面地址>";

pub fn open_surface(version: &str, base_url: Option<&str>) -> Value {
    let server = base_url
        .filter(|url| !url.trim().is_empty())
        .unwrap_or(PLACEHOLDER_BASE);
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "warp-hub open API",
            "version": version,
            "description": "制品 / 镜像分发控制面的**开放面**：站点与安装脚本用。\
                令牌由 wist-cred 签发（角色 download），且必须声明 resources.components。",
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
                    "summary": "组件下载地址",
                    "description": "镜像引用 + Release 包预签名 URL。只返回凭据 resources.components 范围内的组件。",
                    "parameters": [
                        {
                            "name": "component",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string", "minLength": 1 }
                        },
                        {
                            "name": "version",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "string" },
                            "description": "省略时取最近一次分发，或 hub_object 的最新版本"
                        },
                        {
                            "name": "expires",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "integer", "minimum": 30, "maximum": 3600, "default": 300 },
                            "description": "预签名 URL 有效期（秒）"
                        }
                    ],
                    "responses": {
                        "200": { "description": "component / version / images[] / packages[]" },
                        "400": { "description": "version_required：未给版本且没有可用的分发记录" },
                        "401": { "description": "缺少 / 无效令牌" },
                        "403": { "description": "缺少角色，或凭据没有声明 resources.components" },
                        "404": { "description": "组件不存在，或不在凭据授权范围（不区分）" },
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
                        },
                        {
                            "name": "expires",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "integer", "minimum": 30, "maximum": 3600, "default": 300 }
                        }
                    ],
                    "responses": {
                        "302": { "description": "Location: 现签的 GET URL" },
                        "401": { "description": "缺少 / 无效令牌" },
                        "403": { "description": "缺少角色，或凭据没有声明 resources.components" },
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
    let spec = open_surface("0", None);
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
