//! Closed grammar for human decisions. A condition is either prose or one
//! comparison. Never feed an invalid comparison to the prose router.
use super::{
    BTreeMap, CompiledBlueprint, CompiledGate, CompiledScope, CompiledStageBody, GateOutputs,
};
use crate::error::{DomainError, DomainResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Comparison<'a> {
    gate: &'a str,
    expected: &'a str,
    equal: bool,
}

fn invalid(reason: &str) -> DomainError {
    DomainError::validation(format!("invalid gate predicate: {reason}"))
}

fn comparison(text: &str) -> DomainResult<Option<Comparison<'_>>> {
    let bad_syntax =
        || invalid("expected one comparison of the form gate == 'label' or gate != 'label'");
    let Some(offset) = ["==", "!="]
        .into_iter()
        .filter_map(|op| text.find(op))
        .min()
    else {
        if text.contains('=') || text.contains("&&") || text.contains("||") {
            return Err(bad_syntax());
        }
        return Ok(None);
    };
    let start = &text[offset..];
    let gate = text[..offset].trim();
    let rhs = start[2..].trim();
    if gate.is_empty() || gate.contains(['=', '!', '|', '&', '(', ')', '\'', '"']) {
        return Err(bad_syntax());
    }
    let expected = match rhs.chars().next() {
        Some(quote @ ('\'' | '"')) => {
            let raw = rhs[1..].strip_suffix(quote).ok_or_else(bad_syntax)?;
            if raw.contains(quote) {
                return Err(bad_syntax());
            }
            raw.trim()
        }
        _ if rhs.contains(char::is_whitespace)
            || rhs.contains(['=', '!', '|', '&', '(', ')', '\'', '"', '<', '>']) =>
        {
            return Err(bad_syntax());
        }
        _ => rhs,
    };
    if expected.is_empty() {
        return Err(bad_syntax());
    }
    Ok(Some(Comparison {
        gate,
        expected,
        equal: start.starts_with("=="),
    }))
}

/// None is prose. An unrecorded decision never satisfies even an inequality.
pub fn evaluate_gate_predicate(
    text: &str,
    answers: &BTreeMap<String, String>,
) -> DomainResult<Option<bool>> {
    Ok(comparison(text)?.map(|c| {
        answers
            .get(c.gate)
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(c.expected) == c.equal)
    }))
}

#[derive(Default)]
struct Registry<'a> {
    scoped: BTreeMap<String, (&'a str, usize, &'a CompiledGate)>,
    unique: BTreeMap<&'a str, Option<&'a str>>,
}

impl<'a> Registry<'a> {
    fn index(&mut self, scope: &'a CompiledScope) -> DomainResult<()> {
        for stage in scope.stages.values() {
            for (index, gate) in stage.gates.iter().enumerate() {
                GateOutputs::parse(&gate.outputs)?;
                let key = format!("{}:{}", stage.name, gate.name);
                if gate.name.contains(':')
                    || self
                        .scoped
                        .insert(key, (&stage.name, index, gate))
                        .is_some()
                {
                    return Err(invalid("duplicate or ambiguous gate name"));
                }
                self.unique
                    .entry(&gate.name)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(&stage.name));
            }
            if let CompiledStageBody::Scope(inner) = &stage.body {
                self.index(inner)?
            }
        }
        Ok(())
    }

    fn check(&self, text: Option<&str>, stage: &str, position: usize) -> DomainResult<()> {
        let Some(c) = comparison(text.unwrap_or_default())? else {
            return Ok(());
        };
        let found = if c.gate.contains(':') {
            self.scoped.get(c.gate)
        } else {
            // Prefer a decision from this stage. Other repeated names must
            // use stage:gate so no path can silently change their meaning.
            self.scoped.get(&format!("{stage}:{}", c.gate)).or_else(|| {
                let owner = self.unique.get(c.gate)?.as_ref()?;
                self.scoped.get(&format!("{owner}:{}", c.gate))
            })
        };
        let &(owner, index, gate) = found
            .ok_or_else(|| invalid("unknown or ambiguous gate, use stage:gate for shared names"))?;
        if owner == stage && index >= position {
            return Err(invalid(
                "a gate may only depend on an earlier gate in its stage",
            ));
        }
        if GateOutputs::parse(&gate.outputs)?
            .select(c.expected)
            .is_err()
        {
            return Err(invalid("comparison value is not a declared gate choice"));
        }
        Ok(())
    }

    fn validate(&self, scope: &CompiledScope) -> DomainResult<()> {
        for edge in &scope.start_to {
            self.check(edge.when.as_deref(), "", 0)?;
        }
        for stage in scope.stages.values() {
            for (index, gate) in stage.gates.iter().enumerate() {
                self.check(gate.when.as_deref(), &stage.name, index)?;
            }
            for edge in &stage.to {
                self.check(edge.when.as_deref(), &stage.name, stage.gates.len())?;
            }
            if let CompiledStageBody::Scope(inner) = &stage.body {
                self.validate(inner)?;
            }
        }
        Ok(())
    }
}

impl CompiledBlueprint {
    /// Apply to the expanded graph, including inherited stages and saved
    /// snapshots from releases predating strict predicate parsing.
    pub fn validate_gate_predicates(&self) -> DomainResult<()> {
        let mut registry = Registry::default();
        registry.index(&self.root)?;
        registry.validate(&self.root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_single_complete_comparison_is_evaluated() -> DomainResult<()> {
        let answers = BTreeMap::from([
            ("plan:final review".into(), "Review complete".into()),
            ("gate".into(), "a==b".into()),
        ]);
        for expression in [
            " plan:final review == 'Review complete' ",
            "plan:final review==\"review COMPLETE\"",
            "plan:final review != reject",
            "gate == 'a==b'",
        ] {
            assert_eq!(
                evaluate_gate_predicate(expression, &answers)?,
                Some(true),
                "{expression}"
            );
        }
        for expression in ["missing != no", "missing == yes", "gate != 'a==b'"] {
            assert_eq!(
                evaluate_gate_predicate(expression, &answers)?,
                Some(false),
                "{expression}"
            );
        }
        for expression in [
            "gate = yes",
            "!gate == yes",
            "gate !== no",
            "gate != 'no' || gate == yes",
            "gate == 'yes' trailing",
            "gate == 'a==b\"",
            "gate == ''",
            "gate !=",
            "gate == \"",
            "gate == x&&y",
        ] {
            assert!(
                evaluate_gate_predicate(expression, &answers).is_err(),
                "{expression}"
            );
        }
        assert_eq!(
            evaluate_gate_predicate("Human review required!", &answers)?,
            None
        );
        Ok(())
    }
}
