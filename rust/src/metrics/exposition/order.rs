// Copyright 2022 The Go Authors. All rights reserved.
// Adapted from Go 1.27.5 src/sort/{sort,zsortinterface}.go.
// See ../../../GO-SORT-LICENSE for the BSD license.

//! goautoneg compares quality OR specificity. A high-quality wildcard and
//! a low-quality concrete type may each sort before the other. No Rust
//! comparison sort can take that relation as an ordering. Follow the Go
//! comparison and swap sequence, including unstable ties for long lists.
//! Keep this private to Accept negotiation. No arbitrary comparator or
//! unchecked indexing, and recurse only on the smaller partition.

use super::Format;

#[derive(Clone, Copy)]
pub(super) struct Offer<'a> {
    pub quality: f32,
    pub specific_type: bool,
    pub specific_subtype: bool,
    pub format: Option<(Format, &'a str)>,
}

impl Offer<'_> {
    fn before(self, other: Self) -> bool {
        self.quality > other.quality
            || (self.specific_type && !other.specific_type)
            || (self.specific_subtype && !other.specific_subtype)
    }
}

pub(super) fn order(list: &mut [Offer<'_>]) {
    sort(
        list,
        0,
        list.len(),
        list.len().checked_ilog2().map_or(0, |n| n + 1),
    );
}

fn sort(v: &mut [Offer<'_>], mut lo: usize, mut hi: usize, mut budget: u32) {
    let (mut balanced, mut partitioned) = (true, true);
    while hi - lo > 12 {
        let len = hi - lo;
        if budget == 0 {
            heap_sort(&mut v[lo..hi]);
            return;
        }
        if !balanced {
            scatter(&mut v[lo..hi]);
            budget -= 1;
        }
        let (mut pivot, swaps) = pivot(&v[lo..hi]);
        if swaps == 12 {
            v[lo..hi].reverse();
            pivot = len - 1 - pivot;
        }
        if balanced && partitioned && matches!(swaps, 0 | 12) && nearly_sorted(v, lo, hi) {
            return;
        }
        pivot += lo;
        let equal = lo > 0 && !v[lo - 1].before(v[pivot]);
        v.swap(lo, pivot);
        let key = v[lo];
        // With a preceding equal pivot, group its peers on the left.
        let left = |x: Offer<'_>| if equal { !key.before(x) } else { x.before(key) };
        let (mut i, mut j) = (lo + 1, hi - 1);
        let mut clean = true;
        loop {
            while i <= j && left(v[i]) {
                i += 1;
            }
            while i <= j && !left(v[j]) {
                j -= 1;
            }
            if i > j {
                break;
            }
            v.swap(i, j);
            clean = false;
            i += 1;
            j -= 1;
        }
        if equal {
            lo = i;
            continue;
        }
        v.swap(lo, j);
        partitioned = clean;
        let (a, b) = (j - lo, hi - j);
        balanced = a.min(b) >= len / 8;
        if a < b {
            sort(v, lo, j, budget);
            lo = j + 1;
        } else {
            sort(v, j + 1, hi, budget);
            hi = j;
        }
    }
    for i in lo + 1..hi {
        shift_left(v, i, lo);
    }
}

fn shift_left(v: &mut [Offer<'_>], mut i: usize, lower: usize) {
    while i > lower && v[i].before(v[i - 1]) {
        v.swap(i, i - 1);
        i -= 1;
    }
}

fn nearly_sorted(v: &mut [Offer<'_>], lo: usize, hi: usize) -> bool {
    let mut i = lo + 1;
    for _ in 0..5 {
        while i < hi && !v[i].before(v[i - 1]) {
            i += 1;
        }
        if i == hi {
            return true;
        }
        if hi - lo < 50 {
            return false;
        }
        v.swap(i, i - 1);
        if i - lo >= 2 {
            // Go's partial insertion pass scans to index zero.
            shift_left(v, i - 1, 0);
        }
        for j in i + 1..hi {
            if !v[j].before(v[j - 1]) {
                break;
            }
            v.swap(j, j - 1);
        }
    }
    false
}

fn pivot(v: &[Offer<'_>]) -> (usize, usize) {
    let mut swaps = 0;
    let mut median = |a: usize, b: usize, c: usize| {
        let mut index = [a, b, c];
        for i in [0, 1, 0] {
            if v[index[i + 1]].before(v[index[i]]) {
                index.swap(i, i + 1);
                swaps += 1;
            }
        }
        index[1]
    };
    let quarter = v.len() / 4;
    let mut indices = [quarter, quarter * 2, quarter * 3];
    if v.len() >= 50 {
        indices = indices.map(|i| median(i - 1, i, i + 1));
    }
    let [a, b, c] = indices;
    (median(a, b, c), swaps)
}

fn scatter(v: &mut [Offer<'_>]) {
    let mut bits = v.len() as u64;
    let mask = (v.len() + 1).next_power_of_two() - 1;
    let mid = v.len() / 4 * 2;
    for i in mid - 1..=mid + 1 {
        bits ^= bits << 13;
        bits ^= bits >> 7;
        bits ^= bits << 17;
        v.swap(i, (bits as usize & mask) % v.len());
    }
}

fn heap_sort(v: &mut [Offer<'_>]) {
    fn sift(v: &mut [Offer<'_>], mut root: usize) {
        while root * 2 + 1 < v.len() {
            let mut child = root * 2 + 1;
            if child + 1 < v.len() && v[child].before(v[child + 1]) {
                child += 1;
            }
            if !v[root].before(v[child]) {
                break;
            }
            v.swap(root, child);
            root = child;
        }
    }
    for i in (0..v.len() / 2).rev() {
        sift(v, i);
    }
    for i in (1..v.len()).rev() {
        v.swap(0, i);
        sift(&mut v[..i], 0);
    }
}
