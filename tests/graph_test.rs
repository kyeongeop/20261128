mod common;

use rollback_impact::graph::{build_graph, require_rollback_candidate, GraphRequest};
use rollback_impact::model::{Disposition, ImpactKind};

use common::{demo_dir, lone_release_dir, FIXED_NOW};

fn demo_graph() -> rollback_impact::ImpactGraph {
    let dir = demo_dir();
    let request = GraphRequest {
        fixture_dir: &dir,
        product: "payments-gateway",
        version: "1.4.0",
        generated_at: FIXED_NOW,
    };
    build_graph(&request).expect("demo 夹具应成功生成影响图")
}

#[test]
fn aggregates_all_four_downstream_kinds() {
    let graph = demo_graph();
    let all: Vec<_> = graph
        .immediate
        .iter()
        .chain(graph.manual_coordination.iter())
        .collect();

    for kind in [
        ImpactKind::DirectDependency,
        ImpactKind::MirrorReplica,
        ImpactKind::TestEnvironment,
        ImpactKind::DownloadedCredential,
    ] {
        assert!(
            all.iter().any(|node| node.kind == kind),
            "影响图必须包含 {kind:?} 类别"
        );
    }
}

#[test]
fn classifies_immediate_and_manual_objects() {
    let graph = demo_graph();

    let immediate_ids: Vec<&str> = graph
        .immediate
        .iter()
        .map(|n| n.object_id.as_str())
        .collect();
    assert!(immediate_ids.contains(&"mirror-cn-east"));
    assert!(immediate_ids.contains(&"env-staging"));
    assert!(immediate_ids.contains(&"cred-ops-bot"));

    let manual_ids: Vec<&str> = graph
        .manual_coordination
        .iter()
        .map(|n| n.object_id.as_str())
        .collect();
    assert!(manual_ids.contains(&"mirror-eu-central"));
    assert!(manual_ids.contains(&"env-perf"));
    assert!(manual_ids.contains(&"cred-partner-a"));

    assert_eq!(graph.immediate_count, graph.immediate.len());
    assert_eq!(graph.manual_count, graph.manual_coordination.len());
    assert_eq!(graph.immediate_count, 3);
    assert_eq!(graph.manual_count, 6);
    assert!(graph
        .immediate
        .iter()
        .all(|n| n.disposition == Disposition::Immediate));
    assert!(graph
        .manual_coordination
        .iter()
        .all(|n| n.disposition == Disposition::ManualCoordination));
}

#[test]
fn walks_transitive_dependencies_with_depth_and_path() {
    let graph = demo_graph();
    let deps: Vec<_> = graph
        .manual_coordination
        .iter()
        .filter(|n| n.kind == ImpactKind::DirectDependency)
        .collect();

    let direct = deps
        .iter()
        .find(|n| n.object_id == "checkout-service@3.1.0")
        .expect("直接依赖必须出现");
    assert_eq!(direct.depth, 1);
    assert_eq!(
        direct.path,
        vec!["payments-gateway@1.4.0", "checkout-service@3.1.0"]
    );

    let transitive = deps
        .iter()
        .find(|n| n.object_id == "finance-report@0.9.0")
        .expect("三级传递依赖必须被 BFS 收敛");
    assert_eq!(transitive.depth, 3);
    assert_eq!(
        transitive.path,
        vec![
            "payments-gateway@1.4.0",
            "checkout-service@3.1.0",
            "billing-jobs@2.5.0",
            "finance-report@0.9.0",
        ]
    );
}

#[test]
fn picks_latest_non_yanked_previous_release() {
    let graph = demo_graph();
    // 1.2.1 已撤回，因此候选应为 1.3.0。
    assert_eq!(graph.rollback_candidate.as_deref(), Some("1.3.0"));
}

#[test]
fn missing_candidate_is_none_and_error_is_e1008_on_demand() {
    let dir = lone_release_dir();
    let request = GraphRequest {
        fixture_dir: &dir,
        product: "greenfield-api",
        version: "0.1.0",
        generated_at: FIXED_NOW,
    };
    let graph = build_graph(&request).expect("单版本夹具仍可生成影响图");
    assert_eq!(graph.rollback_candidate, None);

    let err = require_rollback_candidate(&graph).expect_err("无历史版本应报错");
    assert_eq!(err.code(), "E1008");
}

#[test]
fn output_is_deterministic_across_runs() {
    let first = demo_graph();
    let second = demo_graph();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(&second).unwrap()
    );
}
