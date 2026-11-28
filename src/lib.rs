//! 发布制品管理平台 —— 制品隔离与恢复。
//!
//! 能力：
//! - 将指定版本移出全部下载入口并冻结后续推广（[`store::ArtifactStore::quarantine`]）
//! - 原样保留原始包，并基于 `sha2`/`object` 固化哈希与对象证据
//! - 恢复到指定渠道必须经过第二人确认（[`store::ArtifactStore::request_recovery`]
//!   与 [`store::ArtifactStore::decide_recovery`]）
//! - 错误码稳定，见 [`error::Error`]

pub mod error;
pub mod inspect;
pub mod model;
pub mod recovery;
pub mod store;

pub use error::{Error, Result};
pub use store::{ArtifactStore, QuarantineInput, RecoveryDecisionInput, RecoveryRequestInput};
