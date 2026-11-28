use crate::model::{SignaturePolicy, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionAggregate {
    pub decision: Verdict,
    pub allow_count: usize,
    pub deny_count: usize,
}

pub fn aggregate_decisions(verdicts: impl IntoIterator<Item = Verdict>) -> DecisionAggregate {
    let mut aggregate = DecisionAggregate {
        decision: Verdict::Deny,
        allow_count: 0,
        deny_count: 0,
    };
    for verdict in verdicts {
        match verdict {
            Verdict::Allow => aggregate.allow_count += 1,
            Verdict::Deny => aggregate.deny_count += 1,
        }
        aggregate.decision = aggregate.decision.strictest(verdict);
    }
    aggregate
}

pub fn scope_matches(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let mut pattern_index = 0;
    let mut value_index = 0;
    let mut star_index = None;
    let mut star_value_index = 0;

    while value_index < value.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == '?' || pattern[pattern_index] == value[value_index])
        {
            pattern_index += 1;
            value_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            star_value_index = value_index;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_value_index += 1;
            value_index = star_value_index;
        } else {
            return false;
        }
    }

    pattern[pattern_index..]
        .iter()
        .all(|character| *character == '*')
}

pub fn any_scope_matches(patterns: &[String], value: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| scope_matches(pattern, value))
}

pub fn policy_matches_product(policy: &SignaturePolicy, product_line: &str, at: i64) -> bool {
    policy.is_effective_at(at) && any_scope_matches(&policy.product_lines, product_line)
}

pub fn publisher_is_allowed(policy: &SignaturePolicy, publisher: &str) -> bool {
    any_scope_matches(&policy.publishers, publisher)
}
