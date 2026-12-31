//! Go measures expression height after joining literals, flattening
//! noncapturing groups and factoring alternatives. The HIR simplifies
//! repetitions like {0} and {1} too early to use for this check.
//! This path runs only if the default syntax nesting limit was exceeded.
use anyhow::{Result, ensure};
use regex_syntax::{
    ast::{self, Ast, Flag, RepetitionKind, RepetitionRange},
    hir::{
        Class as HirClass, ClassUnicode, ClassUnicodeRange, Hir, HirKind,
        translate::{Translator, TranslatorBuilder},
    },
};

const HEIGHT: usize = 1000;

// The prefix analyzer and compiler use recursion. Allocate the extra
// stack only on the exceptional path and never on a DNS worker.
pub(super) fn on_stack<T: Send>(f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("regexp-compile".into())
            .stack_size(16 << 20)
            .spawn_scoped(scope, f)?
            .join()
            .map_err(|_| anyhow::anyhow!("regexp compiler panicked"))?
    })
}

pub(super) fn parse(pattern: &str) -> Result<Hir> {
    let ast = ast::parse::ParserBuilder::new()
        .nest_limit(16_384)
        .build()
        .parse(pattern)?;
    ast::visit(
        &ast,
        Check {
            nodes: Vec::new(),
            work: 64 << 20,
            runes: (128 << 20) / 4,
            pattern,
            fold: false,
            dot: false,
            groups: Vec::new(),
        },
    )?;
    // The caller never reads captures. After checking Go's complete
    // syntax tree, omit outer wrappers that cannot change the match.
    // Keep their depth in the independent compiler limit below.
    let mut body = &ast;
    let mut captures = 0;
    while let Ast::Group(group) = body {
        if group.flags().is_some_and(|flags| !flags.items.is_empty()) {
            break;
        }
        captures += usize::from(group.is_capturing());
        body = &group.ast;
    }
    let hir = Translator::new().translate(pattern, body)?;
    // Also bound the recursion of the Rust compiler independently. HIR
    // need not collapse the same alternatives or classes as Go.
    let mut levels = vec![std::slice::from_ref(&hir).iter()];
    while let Some(nodes) = levels.last_mut() {
        if let Some(node) = nodes.next() {
            ensure!(captures + levels.len() <= 1024, "regexp nested too deeply");
            levels.push(node.kind().subs().iter());
        } else {
            levels.pop();
        }
    }
    Ok(hir)
}

enum Node {
    Empty,
    Text(String, bool),
    // Character class or exact repetition of one character. Only these
    // and literal strings are eligible for common prefix factoring.
    Simple(ClassUnicode, Option<u32>),
    Flags,
    Other(usize),
    Seq(Vec<Node>),
    Alt(Vec<Node>),
}

use Node::*;

fn folded_class(c: char) -> ClassUnicode {
    let mut set = ClassUnicode::new([ClassUnicodeRange::new(c, c)]);
    set.case_fold_simple();
    for &(_, other) in super::extra_folds(c as u32, c as u32) {
        let other = char::from_u32(other).unwrap();
        set.push(ClassUnicodeRange::new(other, other));
    }
    set
}

// Go represents a pair whose only simple folds are each other as
// a case-insensitive literal. Larger sets stay character classes.
fn fold_pair(c: &ClassUnicode) -> Option<char> {
    let first = match c.ranges() {
        [a, b] if a.start() == a.end() && b.start() == b.end() => a.start(),
        [a] if a.end() as u32 == a.start() as u32 + 1 => a.start(),
        _ => return None,
    };
    (folded_class(first) == *c).then_some(first)
}

impl Node {
    fn height(&self) -> usize {
        match self {
            Seq(v) | Alt(v) => 1 + v.iter().map(Node::height).max().unwrap_or(0),
            Other(n) => *n,
            Simple(_, Some(_)) => 2,
            _ => 1,
        }
    }

    fn single(&self) -> bool {
        matches!(self, Simple(_, None)) || matches!(self, Text(t, _) if t.chars().nth(1).is_none())
    }

    fn as_class(&self) -> ClassUnicode {
        match self {
            Simple(c, None) => c.clone(),
            Text(t, fold) => {
                let c = t.chars().next().unwrap();
                if *fold {
                    folded_class(c)
                } else {
                    ClassUnicode::new([ClassUnicodeRange::new(c, c)])
                }
            }
            _ => unreachable!(),
        }
    }

    fn leading(&self) -> &Node {
        match self {
            Seq(v) => &v[0],
            _ => self,
        }
    }

    fn strip(&mut self, n: usize) {
        match self {
            Text(s, _) if n < s.len() => {
                s.drain(..n);
            }
            Seq(v) => {
                v[0].strip(n);
                if matches!(v[0], Empty) {
                    v.remove(0);
                    if v.len() == 1 {
                        *self = v.pop().unwrap();
                    }
                }
            }
            _ => *self = Empty,
        }
    }
}

fn concat(items: Vec<Node>) -> Node {
    let mut out = Vec::new();
    for node in items {
        match (out.last_mut(), node) {
            (_, Flags) => {}
            (_, Seq(v)) => out.extend(v),
            (Some(Text(t, a)), Text(s, b)) if *a == b => t.push_str(&s),
            (_, other) => out.push(other),
        }
    }
    match out.len() {
        0 => Empty,
        1 => out.pop().unwrap(),
        _ => Seq(out),
    }
}

struct Check<'a> {
    pattern: &'a str,
    fold: bool,
    dot: bool,
    groups: Vec<(bool, bool)>,
    nodes: Vec<Node>,
    work: usize,
    runes: usize,
}

impl Check<'_> {
    // Go counts the literal again whenever concat and alternate push
    // their result, plus once more when closing a noncapturing group.
    // A small source can otherwise build up quadratic copying work.
    fn close_literal(&mut self, noncapturing: bool) -> Result<()> {
        if let Some(Text(text, _)) = self.nodes.last() {
            self.count_runes(text.chars().count() * (2 + usize::from(noncapturing)))?;
        }
        Ok(())
    }

    fn count_runes(&mut self, n: usize) -> Result<()> {
        self.runes = self
            .runes
            .checked_sub(n)
            .ok_or_else(|| anyhow::anyhow!("regexp too large"))?;
        Ok(())
    }

    // Adjacent single characters merge when a bar is read, then again
    // after factoring. For example a|b|bc and a|bc|b have different heights.
    fn merge(&mut self, out: &mut Vec<Node>, item: Node) -> Result<()> {
        if item.single()
            && let Some(last) = out.last_mut()
            && last.single()
        {
            if !matches!((&*last, &item), (Text(a, x), Text(b, y)) if a == b && x == y) {
                let mut set = last.as_class();
                let new = item.as_class();
                self.charge(
                    std::mem::size_of_val(set.ranges()) + std::mem::size_of_val(new.ranges()),
                )?;
                set.union(&new);
                *last = Simple(set, None);
            }
        } else if !matches!((&item, out.last()), (Empty, Some(Empty))) {
            out.push(item);
        }
        Ok(())
    }

    // Charge cumulative spans at nodes that flatten or copy their
    // children. Also account for repeated scans of common prefixes.
    fn charge(&mut self, size: usize) -> Result<()> {
        self.work = self
            .work
            .checked_sub(size)
            .ok_or_else(|| anyhow::anyhow!("nested regexp too large"))?;
        Ok(())
    }

    fn alternate(&mut self, items: Vec<Node>, level: usize) -> Result<Node> {
        ensure!(level <= HEIGHT, "regexp nested too deeply");
        let mut arms = Vec::new();
        for item in items {
            match item {
                Alt(v) => arms.extend(v),
                node => arms.push(node),
            }
        }
        let mut output = Vec::new();
        let mut it = arms.into_iter().peekable();
        while let Some(first) = it.next() {
            let mut len = match first.leading() {
                Text(text, _) => text.len(),
                Simple(_, _) => 0,
                _ => {
                    self.merge(&mut output, first)?;
                    continue;
                }
            };
            let mut run = Vec::new();
            while let Some(next) = it.peek() {
                match (first.leading(), next.leading()) {
                    (Text(a, x), Text(b, y)) if x == y => {
                        let shared = a[..len]
                            .chars()
                            .zip(b.chars())
                            .take_while(|(x, y)| x == y)
                            .map(|(c, _)| c.len_utf8())
                            .sum();
                        if shared == 0 {
                            break;
                        }
                        len = shared;
                    }
                    (Simple(a, x), Simple(b, y)) if a == b && x == y => {}
                    _ => break,
                }
                run.push(it.next().unwrap());
            }
            if run.is_empty() {
                self.merge(&mut output, first)?;
                continue;
            }
            run.insert(0, first);
            // Charge retained text and all vector moves before recursing.
            for node in &run {
                if let Seq(v) = node {
                    self.charge(std::mem::size_of_val(&v[..]))?;
                }
                match node.leading() {
                    Text(t, _) => self.charge(t.len())?,
                    Simple(c, _) => self.charge(std::mem::size_of_val(c.ranges()))?,
                    _ => unreachable!(),
                }
            }
            let prefix = match run[0].leading() {
                Text(t, fold) => Text(t[..len].to_owned(), *fold),
                Simple(key, n) => Simple(key.clone(), *n),
                _ => unreachable!(),
            };
            for node in &mut run {
                node.strip(len);
            }
            let suffix = self.alternate(run, level + 1)?;
            output.push(Seq(vec![prefix, suffix]));
        }
        Ok(if output.len() == 1 {
            output.pop().unwrap()
        } else {
            Alt(output)
        })
    }
}

impl ast::Visitor for Check<'_> {
    type Output = ();
    type Err = anyhow::Error;

    fn finish(mut self) -> Result<()> {
        self.close_literal(false)
    }

    fn visit_pre(&mut self, node: &Ast) -> Result<()> {
        let flags = match node {
            Ast::Group(g) => {
                self.groups.push((self.fold, self.dot));
                g.flags()
            }
            Ast::Flags(f) => Some(&f.flags),
            _ => None,
        };
        if let Some(flags) = flags {
            self.fold = flags.flag_state(Flag::CaseInsensitive).unwrap_or(self.fold);
            self.dot = flags
                .flag_state(Flag::DotMatchesNewLine)
                .unwrap_or(self.dot);
        }
        Ok(())
    }

    fn visit_post(&mut self, node: &Ast) -> Result<()> {
        if matches!(node, Ast::Concat(_) | Ast::Alternation(_)) {
            let span = node.span();
            self.charge(span.end.offset - span.start.offset)?;
        }
        let item = match node {
            Ast::Group(g) => {
                (self.fold, self.dot) = self.groups.pop().unwrap();
                self.close_literal(!g.is_capturing())?;
                if !g.is_capturing() {
                    return Ok(());
                }
                Other(1 + self.nodes.pop().unwrap().height())
            }
            Ast::Repetition(r) => {
                let child = self.nodes.pop().unwrap();
                let count = match r.op.kind {
                    RepetitionKind::Range(RepetitionRange::Exactly(n)) => Some(n),
                    RepetitionKind::Range(RepetitionRange::Bounded(a, b)) if a == b => Some(a),
                    _ => None,
                };
                if child.single()
                    && let Some(n) = count
                {
                    Simple(child.as_class(), Some(n))
                } else {
                    Other(1 + child.height())
                }
            }
            Ast::Concat(c) => {
                let parts = self.nodes.split_off(self.nodes.len() - c.asts.len());
                concat(parts)
            }
            Ast::Alternation(a) => {
                let parts = self.nodes.split_off(self.nodes.len() - a.asts.len());
                let mut arms = Vec::new();
                for item in parts {
                    self.merge(&mut arms, item)?;
                }
                self.alternate(arms, 1)?
            }
            Ast::Literal(l) => {
                self.count_runes(1)?;
                let c = if !self.fold {
                    l.c
                } else if l.c.is_ascii() {
                    l.c.to_ascii_uppercase()
                } else {
                    folded_class(l.c).ranges()[0].start()
                };
                Text(c.to_string(), self.fold)
            }
            Ast::ClassBracketed(_) | Ast::ClassPerl(_) | Ast::ClassUnicode(_) | Ast::Dot(_) => {
                let hir = TranslatorBuilder::new()
                    .case_insensitive(self.fold)
                    .dot_matches_new_line(self.dot)
                    .build()
                    .translate(self.pattern, node)?;
                match hir.kind() {
                    HirKind::Literal(l) => Text(std::str::from_utf8(&l.0)?.to_owned(), false),
                    HirKind::Class(HirClass::Unicode(c)) => {
                        self.charge(std::mem::size_of_val(c.ranges()))?;
                        if let Some(ch) = fold_pair(c) {
                            Text(ch.to_string(), true)
                        } else {
                            Simple(c.clone(), None)
                        }
                    }
                    _ => Other(1),
                }
            }
            Ast::Empty(_) => Empty,
            Ast::Flags(_) => Flags,
            Ast::Assertion(_) => Other(1),
        };
        ensure!(item.height() <= HEIGHT, "regexp nested too deeply");
        self.nodes.push(item);
        Ok(())
    }
}
