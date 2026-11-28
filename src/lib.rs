//! 发布回滚影响图。
//!
//! 只读仓库内夹具，汇总直接依赖、镜像副本、测试环境与已下载凭证四类下游，
//! 区分可立即回滚与需人工协调对象，并导出回滚清单。

pub mod error;
pub mod export;
pub mod graph;
pub mod inspect;
pub mod loader;
pub mod model;

pub use error::{ImpactError, ImpactResult};
pub use export::ExportFormat;
pub use graph::build_graph;
pub use model::{Disposition, ImpactGraph, ImpactKind, ImpactNode, RollbackChecklist};
