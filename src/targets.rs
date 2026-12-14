//! 有限 target 目录：云 × 大区（不按城市拆）。
//!
//! target 是**契约层**的有限集合：`txc-cn` / `txc-hk` / `ali-cn` / `ali-hk` /
//! `aws-cn` / `aws-hk`。真正的 registry / storage 地址由部署配置里的
//! `[[targets]]` 决定；目录只负责「有哪些组合、各代表哪朵云哪个大区」。
//!
//! 未在当前 hub 配置的目录项仍在 OpenAPI 枚举里可见；调用时返回
//! `target_not_configured`（与完全未知的 `target_not_found` 区分）。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetProfile {
    /// target 的唯一名字（`<cloud>-<region>`）。
    pub id: &'static str,
    pub cloud: &'static str,
    /// `cn` = 中国大陆，`hk` = 中国香港；不细分城市。
    pub region: &'static str,
    /// 文档里展示的默认落点提示（实际地址以 `[[targets]]` 为准）。
    pub hint: &'static str,
}

pub const TARGET_CATALOG: &[TargetProfile] = &[
    TargetProfile {
        id: "txc-cn",
        cloud: "tencent",
        region: "cn",
        hint: "腾讯云 · 大陆 · TCR + COS",
    },
    TargetProfile {
        id: "txc-hk",
        cloud: "tencent",
        region: "hk",
        hint: "腾讯云 · 香港 · TCR + COS",
    },
    TargetProfile {
        id: "ali-cn",
        cloud: "aliyun",
        region: "cn",
        hint: "阿里云 · 大陆 · ACR + OSS",
    },
    TargetProfile {
        id: "ali-hk",
        cloud: "aliyun",
        region: "hk",
        hint: "阿里云 · 香港 · ACR + OSS",
    },
    TargetProfile {
        id: "aws-cn",
        cloud: "aws",
        region: "cn",
        hint: "AWS · 大陆 · ECR（P2）",
    },
    TargetProfile {
        id: "aws-hk",
        cloud: "aws",
        region: "hk",
        hint: "AWS · 香港 · ECR（P2）",
    },
];

pub fn profile(id: &str) -> Option<&'static TargetProfile> {
    TARGET_CATALOG.iter().find(|profile| profile.id == id)
}

pub fn ids() -> Vec<&'static str> {
    TARGET_CATALOG.iter().map(|profile| profile.id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_ids_are_unique_and_cover_cloud_region_pairs() {
        let ids = ids();
        assert_eq!(ids.len(), TARGET_CATALOG.len());
        let unique: std::collections::BTreeSet<_> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len());

        for (cloud, region) in [
            ("tencent", "cn"),
            ("tencent", "hk"),
            ("aliyun", "cn"),
            ("aliyun", "hk"),
            ("aws", "cn"),
            ("aws", "hk"),
        ] {
            assert!(
                TARGET_CATALOG
                    .iter()
                    .any(|profile| profile.cloud == cloud && profile.region == region),
                "missing {cloud}/{region}"
            );
        }
    }

    #[test]
    fn catalog_has_no_city_suffixes() {
        for profile in TARGET_CATALOG {
            let (_, region) = profile.id.rsplit_once('-').expect("cloud-region id");
            assert!(
                matches!(region, "cn" | "hk"),
                "unexpected region in {}",
                profile.id
            );
        }
    }
}
