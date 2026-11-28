//! 回滚影响图构建。
//!
//! 汇总四类下游：直接（含传递）依赖、镜像副本、测试环境、已下载凭证，
//! 并按客观状态把每个对象判定为“可立即回滚”或“需人工协调”。

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::{ImpactError, ImpactResult};
use crate::inspect::inspect_artifacts;
use crate::loader::release_key;
use crate::model::{Disposition, FixtureStore, ImpactGraph, ImpactKind, ImpactNode, Release};

/// 构建参数。`generated_at` 由调用方注入，保证输出可复现、可测试。
pub struct GraphRequest<'a> {
    pub fixture_dir: &'a std::path::Path,
    pub product: &'a str,
    pub version: &'a str,
    pub generated_at: &'a str,
}

/// 计算回滚影响图。
pub fn build_graph(req: &GraphRequest) -> ImpactResult<ImpactGraph> {
    let store = crate::loader::load_fixture_store(req.fixture_dir)?;

    let target = find_release(&store, req.product, req.version)?;
    let rollback_candidate = previous_release(&store, target).map(|r| r.version.clone());
    let platform = store.platform.clone();

    let mut nodes: Vec<ImpactNode> = Vec::new();

    collect_dependencies(&store, target, &mut nodes);
    collect_mirrors(&store, target, &mut nodes);
    collect_environments(&store, target, &mut nodes);
    collect_credentials(&store, target, &mut nodes);

    dedup_and_sort(&mut nodes);

    let blobs = inspect_artifacts(req.fixture_dir, &store)?;

    let mut immediate: Vec<ImpactNode> = Vec::new();
    let mut manual: Vec<ImpactNode> = Vec::new();
    for node in nodes {
        match node.disposition {
            Disposition::Immediate => immediate.push(node),
            Disposition::ManualCoordination => manual.push(node),
        }
    }
    let immediate_count = immediate.len();
    let manual_count = manual.len();

    Ok(ImpactGraph {
        platform,
        target_product: target.product.clone(),
        target_version: target.version.clone(),
        rollback_candidate,
        generated_at: req.generated_at.to_string(),
        immediate_count,
        manual_count,
        immediate,
        manual_coordination: manual,
        blobs,
    })
}

fn find_release<'a>(
    store: &'a FixtureStore,
    product: &str,
    version: &str,
) -> ImpactResult<&'a Release> {
    store
        .releases
        .iter()
        .find(|r| r.product == product && r.version == version)
        .ok_or_else(|| {
            ImpactError::ReleaseNotFound(format!("回滚目标版本不存在: {product}@{version}"))
        })
}

/// 同产品下按发布时间排序，取目标版本之前最近的一条未撤回版本。
fn previous_release<'a>(store: &'a FixtureStore, target: &Release) -> Option<&'a Release> {
    let mut older: Vec<&Release> = store
        .releases
        .iter()
        .filter(|r| {
            r.product == target.product
                && r.version != target.version
                && !r.yanked
                && r.released_at <= target.released_at
        })
        .collect();
    older.sort_by(|a, b| {
        b.released_at
            .cmp(&a.released_at)
            .then_with(|| b.version.cmp(&a.version))
    });
    older.into_iter().next()
}

/// 要求存在可回退的历史版本，否则返回稳定错误码 `E1008`。
pub fn require_rollback_candidate(graph: &ImpactGraph) -> ImpactResult<String> {
    graph.rollback_candidate.clone().ok_or_else(|| {
        ImpactError::NoPreviousRelease(format!(
            "{}@{} 没有可回退的未撤回历史版本",
            graph.target_product, graph.target_version
        ))
    })
}

/// 依赖图中“谁依赖我”的邻接表，键为 `产品@版本`。
fn reverse_edges(store: &FixtureStore) -> BTreeMap<String, Vec<(String, String)>> {
    let mut reverse: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for edge in &store.dependencies {
        let key = release_key(&edge.depends_on_product, &edge.depends_on_version);
        reverse.entry(key).or_default().push((
            edge.dependent_product.clone(),
            edge.dependent_version.clone(),
        ));
    }
    for children in reverse.values_mut() {
        children.sort();
        children.dedup();
    }
    reverse
}

fn collect_dependencies(store: &FixtureStore, target: &Release, nodes: &mut Vec<ImpactNode>) {
    let reverse = reverse_edges(store);
    let target_key = release_key(&target.product, &target.version);

    // BFS：(当前产品, 当前版本, 从目标出发的依赖路径)
    let mut queue: VecDeque<(String, String, Vec<String>)> = VecDeque::new();
    queue.push_back((
        target.product.clone(),
        target.version.clone(),
        vec![target_key.clone()],
    ));
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(target_key);

    while let Some((product, version, path)) = queue.pop_front() {
        let key = release_key(&product, &version);
        let Some(children) = reverse.get(&key) else {
            continue;
        };
        for (child_product, child_version) in children {
            let child_key = release_key(child_product, child_version);
            if !visited.insert(child_key.clone()) {
                continue;
            }
            let mut child_path = path.clone();
            child_path.push(child_key.clone());
            let depth = child_path.len() - 1;
            nodes.push(ImpactNode {
                kind: ImpactKind::DirectDependency,
                object_id: child_key.clone(),
                display_name: format!("下游依赖 {child_key}"),
                // 依赖回滚都需要下游确认兼容性，统一列入人工协调。
                disposition: Disposition::ManualCoordination,
                reason: if depth == 1 {
                    "直接依赖该版本，回滚前需下游确认接口兼容性".to_string()
                } else {
                    format!("传递依赖（深度 {depth}），需沿依赖链逐级确认")
                },
                depth,
                path: child_path.clone(),
            });
            queue.push_back((child_product.clone(), child_version.clone(), child_path));
        }
    }
}

fn collect_mirrors(store: &FixtureStore, target: &Release, nodes: &mut Vec<ImpactNode>) {
    let target_path = vec![release_key(&target.product, &target.version)];
    for replica in store
        .mirror_replicas
        .iter()
        .filter(|r| r.product == target.product && r.version == target.version)
    {
        let (disposition, reason) = if replica.auto_sync {
            (
                Disposition::Immediate,
                "镜像副本开启自动同步，可随源端立即回滚".to_string(),
            )
        } else {
            (
                Disposition::ManualCoordination,
                format!("区域 {} 的副本需人工推送同步", replica.region),
            )
        };
        nodes.push(ImpactNode {
            kind: ImpactKind::MirrorReplica,
            object_id: replica.replica_id.clone(),
            display_name: format!("镜像副本 {}（{}）", replica.replica_id, replica.region),
            disposition,
            reason,
            depth: 0,
            path: target_path.clone(),
        });
    }
}

fn collect_environments(store: &FixtureStore, target: &Release, nodes: &mut Vec<ImpactNode>) {
    let target_path = vec![release_key(&target.product, &target.version)];
    for env in store
        .test_environments
        .iter()
        .filter(|e| e.product == target.product && e.version == target.version)
    {
        let (disposition, reason) = if env.auto_rebuild {
            (
                Disposition::Immediate,
                "测试环境支持流水线自动重建，可立即回滚".to_string(),
            )
        } else {
            (
                Disposition::ManualCoordination,
                format!("测试环境 {} 需人工重建与回归", env.name),
            )
        };
        nodes.push(ImpactNode {
            kind: ImpactKind::TestEnvironment,
            object_id: env.environment_id.clone(),
            display_name: format!("测试环境 {}（{}）", env.environment_id, env.name),
            disposition,
            reason,
            depth: 0,
            path: target_path.clone(),
        });
    }
}

fn collect_credentials(store: &FixtureStore, target: &Release, nodes: &mut Vec<ImpactNode>) {
    let target_path = vec![release_key(&target.product, &target.version)];
    for cred in store
        .credentials
        .iter()
        .filter(|c| c.product == target.product && c.version == target.version)
    {
        let (disposition, reason) = if cred.rotated {
            (
                Disposition::Immediate,
                format!("持有者 {} 的凭证已轮换，旧下载自动失效", cred.holder),
            )
        } else {
            (
                Disposition::ManualCoordination,
                format!("持有者 {} 仍持有未轮换凭证，须人工吊销", cred.holder),
            )
        };
        nodes.push(ImpactNode {
            kind: ImpactKind::DownloadedCredential,
            object_id: cred.credential_id.clone(),
            display_name: format!("已下载凭证 {}（{}）", cred.credential_id, cred.holder),
            disposition,
            reason,
            depth: 0,
            path: target_path.clone(),
        });
    }
}

/// 同类别同对象去重（保留首次出现，即 BFS 最短路径），再做确定性排序。
fn dedup_and_sort(nodes: &mut Vec<ImpactNode>) {
    let mut seen: BTreeSet<(ImpactKind, String)> = BTreeSet::new();
    nodes.retain(|node| seen.insert((node.kind, node.object_id.clone())));
    nodes.sort_by(|a, b| {
        a.kind
            .as_str()
            .cmp(b.kind.as_str())
            .then(a.object_id.cmp(&b.object_id))
    });
}

/// 供测试与 CLI 复用的便捷入口。
pub fn target_label(product: &str, version: &str) -> String {
    release_key(product, version)
}
