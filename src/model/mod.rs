//! 夹具数据模型与回滚影响图的输出模型。

use serde::{Deserialize, Serialize};

/// 夹具根：一个平台目录下的全部发布元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureStore {
    pub platform: String,
    pub releases: Vec<Release>,
    pub artifacts: Vec<Artifact>,
    pub dependencies: Vec<DependencyEdge>,
    pub mirror_replicas: Vec<MirrorReplica>,
    pub test_environments: Vec<TestEnvironment>,
    pub credentials: Vec<DownloadedCredential>,
}

/// 一次发布。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub product: String,
    pub version: String,
    pub released_at: String,
    /// 已被撤回的版本不能作为回退目标。
    #[serde(default)]
    pub yanked: bool,
}

/// 发布制品：发布与二进制 blob 之间的关联。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub artifact_id: String,
    pub product: String,
    pub version: String,
    /// 相对于夹具目录的 blob 路径。
    pub blob_path: String,
    /// 夹具声明的 sha256，加载后会与实算值比对。
    pub sha256: String,
}

/// 直接依赖边：`dependent_product@version` 依赖 `depends_on_product@version`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub dependent_product: String,
    pub dependent_version: String,
    pub depends_on_product: String,
    pub depends_on_version: String,
}

/// 镜像副本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorReplica {
    pub replica_id: String,
    pub region: String,
    pub product: String,
    pub version: String,
    /// 自动同步的副本可立即回滚，需人工推送的需要协调。
    pub auto_sync: bool,
}

/// 测试环境。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestEnvironment {
    pub environment_id: String,
    pub name: String,
    pub product: String,
    pub version: String,
    /// 可通过流水线自动重建的环境可立即回滚。
    pub auto_rebuild: bool,
}

/// 已下载凭证（外发后留痕的访问凭证）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadedCredential {
    pub credential_id: String,
    pub holder: String,
    pub product: String,
    pub version: String,
    /// 凭证是否已经轮换；未轮换的凭证必须人工处理。
    pub rotated: bool,
}

/// 受影响对象的类别，对应需求中的四类下游。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactKind {
    DirectDependency,
    MirrorReplica,
    TestEnvironment,
    DownloadedCredential,
}

impl ImpactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ImpactKind::DirectDependency => "direct_dependency",
            ImpactKind::MirrorReplica => "mirror_replica",
            ImpactKind::TestEnvironment => "test_environment",
            ImpactKind::DownloadedCredential => "downloaded_credential",
        }
    }
}

/// 回滚处置方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// 可立即回滚。
    Immediate,
    /// 需人工协调。
    ManualCoordination,
}

impl Disposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Disposition::Immediate => "immediate",
            Disposition::ManualCoordination => "manual_coordination",
        }
    }
}

/// 影响图中的单个受影响对象。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImpactNode {
    pub kind: ImpactKind,
    pub object_id: String,
    pub display_name: String,
    pub disposition: Disposition,
    /// 触发人工协调或可自动处理的具体原因。
    pub reason: String,
    /// 依赖链上的跳转次数：直接命中为 0，传递依赖递增。
    pub depth: usize,
    /// 从回滚目标到该对象的依赖路径（产品@版本序列）。
    pub path: Vec<String>,
}

/// `object` 解析出的制品二进制元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlobInspection {
    pub artifact_id: String,
    pub blob_path: String,
    pub sha256: String,
    pub file_format: String,
    pub architecture: String,
    pub is_64_bit: bool,
    pub is_shared_library: bool,
    pub byte_size: u64,
}

/// 完整的回滚影响图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImpactGraph {
    pub platform: String,
    pub target_product: String,
    pub target_version: String,
    pub rollback_candidate: Option<String>,
    pub generated_at: String,
    pub immediate_count: usize,
    pub manual_count: usize,
    pub immediate: Vec<ImpactNode>,
    pub manual_coordination: Vec<ImpactNode>,
    pub blobs: Vec<BlobInspection>,
}

/// 可导出的回滚清单（影响图 + 导出元信息）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackChecklist {
    pub export_format: String,
    pub graph: ImpactGraph,
}
