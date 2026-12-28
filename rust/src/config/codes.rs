//! qtype, qclass and rcode take Go machine integers. Only values inside
//! the DNS field's range can match, so discard the rest without narrowing.
use anyhow::Result;

pub(super) enum Codes {
    List(Box<[u16]>),
    Bits { base: u16, words: Box<[u64]> },
}

impl Codes {
    const LINEAR: usize = 16;

    pub(super) fn parse(args: &[&str]) -> Result<Self> {
        let mut codes = Vec::new();
        for arg in args {
            if let Ok(code) = u16::try_from(arg.parse::<isize>()?) {
                codes.push(code);
            }
        }
        if codes.len() > Self::LINEAR {
            codes.sort_unstable();
            codes.dedup();
            let base = codes[0] / 64;
            let count = usize::from(codes[codes.len() - 1] / 64 - base) + 1;
            // A word covers 64 codes and occupies the space of four u16s.
            // Avoid allocating a full bitmap for widely spaced values.
            if codes.len() > Self::LINEAR && count * 4 <= codes.len() {
                let mut words = vec![0u64; count].into_boxed_slice();
                for code in codes {
                    words[usize::from(code / 64 - base)] |= 1 << (code % 64);
                }
                return Ok(Self::Bits { base, words });
            }
        }
        Ok(Self::List(codes.into_boxed_slice()))
    }

    pub(super) fn contains(&self, code: u16) -> bool {
        match self {
            Self::List(values) if values.len() <= Self::LINEAR => values.contains(&code),
            Self::List(values) => values.binary_search(&code).is_ok(),
            Self::Bits { base, words } => words
                .get(usize::from((code / 64).wrapping_sub(*base)))
                .is_some_and(|word| word & (1 << (code % 64)) != 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_bitmaps_preserve_membership() {
        for sequence in [
            vec![],
            vec![u16::MAX, 0, 1, 1],
            vec![2; 35],
            (0..=u16::MAX).step_by(1501).collect(),
            (121..=259).step_by(2).collect(),
            (65400..=u16::MAX).collect(),
        ] {
            let mut expected = vec![false; 65536];
            let mut args = Vec::new();
            for code in sequence.into_iter().rev() {
                expected[usize::from(code)] = true;
                args.push(code.to_string());
            }
            let mut terms: Vec<_> = args.iter().map(String::as_str).collect();
            terms.extend(["-1", "65536", "-65535"]);
            let set = Codes::parse(&terms).unwrap();
            for code in 0..=u16::MAX {
                assert_eq!(set.contains(code), expected[usize::from(code)], "{code}");
            }
        }
        let set = Codes::parse(&["-0", "+1", "08"]).unwrap();
        assert!(set.contains(0) && set.contains(1) && set.contains(8));
        for invalid in ["0x1", "1_0", "x", "9223372036854775808"] {
            assert!(Codes::parse(&["1", invalid]).is_err());
        }
    }
}
