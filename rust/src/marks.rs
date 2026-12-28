//! Query marks are sets. Keep common short lists inline. Larger lists are
//! indexed once and shared by rules and branches until a query adds a mark.
use std::{collections::HashSet, sync::Arc};

#[derive(Clone)]
pub enum Marks {
    Inline { values: [u32; 4], len: u8 },
    Many(Arc<HashSet<u32>>),
}

impl Default for Marks {
    fn default() -> Self {
        Self::Inline {
            values: [0; 4],
            len: 0,
        }
    }
}

impl From<Vec<u32>> for Marks {
    fn from(mut values: Vec<u32>) -> Self {
        values.sort_unstable();
        values.dedup();
        if values.len() > 4 {
            Self::Many(Arc::new(values.into_iter().collect()))
        } else {
            let mut buf = [0; 4];
            buf[..values.len()].copy_from_slice(&values);
            Self::Inline {
                values: buf,
                len: values.len() as u8,
            }
        }
    }
}

impl Marks {
    fn contains(&self, mark: &u32) -> bool {
        match self {
            Self::Inline { values, len } => values[..*len as usize].contains(mark),
            Self::Many(set) => set.contains(mark),
        }
    }

    pub fn intersects(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Many(a), Self::Many(b)) => !a.is_disjoint(b),
            (Self::Inline { values, len }, set) | (set, Self::Inline { values, len }) => {
                values[..*len as usize].iter().any(|v| set.contains(v))
            }
        }
    }

    pub fn add(&mut self, other: &Self) {
        if matches!(self, Self::Inline { len: 0, .. }) {
            *self = other.clone();
            return;
        }
        match other {
            Self::Inline { values, len } => {
                for &v in &values[..*len as usize] {
                    if self.contains(&v) {
                        continue;
                    }
                    match self {
                        Self::Inline { values, len } if (*len as usize) < values.len() => {
                            values[*len as usize] = v;
                            *len += 1;
                        }
                        Self::Inline { values, .. } => {
                            *self =
                                Self::Many(Arc::new(values.iter().copied().chain([v]).collect()));
                        }
                        Self::Many(set) => {
                            Arc::make_mut(set).insert(v);
                        }
                    }
                }
            }
            Self::Many(source) => match self {
                Self::Inline { .. } => {
                    let mut merged = other.clone();
                    merged.add(self);
                    *self = merged;
                }
                Self::Many(dest) => {
                    if !Arc::ptr_eq(dest, source) && !source.is_subset(dest) {
                        Arc::make_mut(dest).extend(source.iter().copied());
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unions_and_branch_snapshots() {
        let inputs = [
            vec![],
            vec![u32::MAX, 0, 0, 1, 1],
            vec![3, 5, 7, 9],
            (0..256).step_by(2).collect(),
            (127..4096).collect(),
        ]
        .map(|raw| {
            (
                raw.iter().copied().collect::<HashSet<_>>(),
                Marks::from(raw),
            )
        });
        for (left, a) in &inputs {
            for (right, b) in &inputs {
                let mut combined = a.clone();
                combined.add(b);
                combined.add(a);
                for (extra, c) in &inputs {
                    let mut child = combined.clone();
                    child.add(c);
                    let mut found = false;
                    for n in (0..=4096).chain([u32::MAX]) {
                        let expected = left.contains(&n) || right.contains(&n);
                        assert_eq!(combined.contains(&n), expected);
                        assert_eq!(child.contains(&n), expected || extra.contains(&n));
                        found |= expected && extra.contains(&n);
                    }
                    assert_eq!(combined.intersects(c), found);
                    assert_eq!(c.intersects(&combined), found);
                }
            }
        }
    }
}
