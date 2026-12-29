//! goautoneg compares quality OR specificity. A high-quality wildcard and
//! a low-quality concrete type may each sort before the other.

use super::Format;

#[derive(Clone, Copy)]
pub(super) struct Offer<'a> {
    pub quality: f32,
    pub specific_type: bool,
    pub specific_subtype: bool,
    pub format: Option<(Format, &'a str)>,
}

impl crate::go_sort::Before for Offer<'_> {
    fn before(self, other: Self) -> bool {
        self.quality > other.quality
            || (self.specific_type && !other.specific_type)
            || (self.specific_subtype && !other.specific_subtype)
    }
}
