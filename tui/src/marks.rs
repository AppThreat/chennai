//! The marks of the places on a flow. Every view of either interface takes them from here, so that
//! a source, a sink and a check look the same in a list, a path, a graph and the code.

/// What a place on a flow is, as far as it is told apart on screen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    #[default]
    Other,
    Check,
    Source,
    Sink,
}

impl Role {
    /// The role that a step or a node of this kind has.
    pub fn of(kind: &str) -> Role {
        match kind {
            // Another place that input of a finding arrives from.
            "source" | "also from" => Role::Source,
            "sink" => Role::Sink,
            // `sanitizer` is how older data names a check.
            "sanitizer" | "check" | "validation" => Role::Check,
            _ => Role::Other,
        }
    }

    /// The mark, one column wide, which tells the roles apart without a color.
    pub fn glyph(self) -> &'static str {
        match self {
            Role::Source => "\u{25cf}",
            Role::Sink => "\u{25c6}",
            Role::Check => "?",
            Role::Other => "\u{25cb}",
        }
    }

    /// The word that says it, for those that have one.
    pub fn word(self) -> Option<&'static str> {
        match self {
            Role::Source => Some("source"),
            Role::Sink => Some("sink"),
            Role::Check => Some("check"),
            Role::Other => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_role_has_a_mark_of_its_own_and_the_kinds_of_old_data_have_one_too() {
        let all = [Role::Other, Role::Check, Role::Source, Role::Sink];
        for (i, role) in all.iter().enumerate() {
            assert!(all[..i].iter().all(|other| other.glyph() != role.glyph() && other.word() != role.word()));
            assert_eq!(role.glyph().chars().count(), 1);
            if let Some(word) = role.word() {
                assert_eq!(Role::of(word), *role);
            }
        }
        assert_eq!(Role::of("sanitizer"), Role::Check);
        assert_eq!((Role::of("propagation"), Role::of("")), (Role::Other, Role::Other));
    }
}
