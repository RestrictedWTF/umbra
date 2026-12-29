use memchr::{memchr2_iter, memmem::Finder};
use std::sync::OnceLock;

pub(crate) struct AsciiQuery<'a> {
    needle: &'a [u8],
    lower: u8,
    upper: u8,
}

impl<'a> AsciiQuery<'a> {
    pub(crate) fn new(query: &'a str) -> Option<Self> {
        let needle = query.as_bytes();
        let last = *needle.last()?;
        Some(Self {
            needle,
            lower: last.to_ascii_lowercase(),
            upper: last.to_ascii_uppercase(),
        })
    }

    pub(crate) fn matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let Some(tail) = bytes.get(self.needle.len() - 1..) else {
            return false;
        };
        memchr2_iter(self.lower, self.upper, tail)
            .any(|i| bytes[i..i + self.needle.len()].eq_ignore_ascii_case(self.needle))
    }
}

struct Pool {
    bytes: Vec<u8>,
    starts: Vec<usize>,
}

impl Pool {
    fn new<T>(rows: &[T], label: fn(&T) -> &str) -> Self {
        let capacity = rows.iter().map(|r| label(r).len() + 1).sum();
        let mut bytes = Vec::with_capacity(capacity);
        let mut starts = Vec::with_capacity(rows.len() + 1);
        for row in rows {
            starts.push(bytes.len());
            bytes.extend_from_slice(label(row).as_bytes());
            bytes.push(0);
        }
        starts.push(bytes.len());
        bytes.make_ascii_lowercase();
        Self { bytes, starts }
    }

    fn visit(&self, query: &str, mut hit: impl FnMut(usize)) {
        let folded = query.to_ascii_lowercase();
        let finder = Finder::new(folded.as_bytes());
        if folded.as_bytes().contains(&0) {
            for (i, span) in self.starts.windows(2).enumerate() {
                if finder.find(&self.bytes[span[0]..span[1] - 1]).is_some() {
                    hit(i);
                }
            }
            return;
        }
        let mut row = 0;
        while let Some(offset) = finder.find(&self.bytes[self.starts[row]..]) {
            let pos = self.starts[row] + offset;
            if pos >= self.starts[row + 1] {
                row += 1;
                if pos >= self.starts[row + 1] {
                    row += self.starts[row + 1..].partition_point(|&next| next <= pos);
                }
            }
            hit(row);
            row += 1;
        }
    }
}

#[derive(Default)]
pub(crate) struct Labels(OnceLock<Pool>);

pub(crate) struct Page<'a, T> {
    pub(crate) items: Vec<&'a T>,
    pub(crate) total: usize,
    pub(crate) offset: usize,
    pub(crate) limit: usize,
}

impl<'a, T> Page<'a, T> {
    fn new(offset: usize, limit: usize) -> Self {
        Self {
            items: Vec::new(),
            total: 0,
            offset,
            limit,
        }
    }

    fn push(&mut self, row: &'a T) {
        if self.total >= self.offset && self.items.len() < self.limit {
            self.items.push(row);
        }
        self.total += 1;
    }

    pub(crate) fn scan(
        rows: &'a [T],
        filter: Option<impl Fn(&T) -> bool>,
        offset: usize,
        limit: usize,
    ) -> Self {
        let mut page = Self::new(offset, limit);
        if let Some(filter) = filter {
            let mut matches = rows.iter().filter(|row| filter(row));
            for row in matches.by_ref().take(offset.saturating_add(limit)) {
                page.push(row);
            }
            page.total += matches.count();
        } else {
            page.total = rows.len();
            let end = offset.saturating_add(limit).min(rows.len());
            page.items.extend(&rows[offset.min(end)..end]);
        }
        page
    }
}

impl Labels {
    pub(crate) fn page<'a, T>(
        &self,
        rows: &'a [T],
        label: fn(&T) -> &str,
        query: Option<&str>,
        filter: Option<impl Fn(&T) -> bool>,
        offset: usize,
        limit: usize,
    ) -> Page<'a, T> {
        let Some(q) = query.filter(|q| !q.is_empty()) else {
            return Page::scan(rows, filter, offset, limit);
        };
        let mut page = Page::new(offset, limit);
        let pool = self.0.get_or_init(|| Pool::new(rows, label));
        pool.visit(q, |i| {
            let row = &rows[i];
            if filter.as_ref().is_none_or(|f| f(row)) {
                page.push(row);
            }
        });
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_and_direct_search_agree_with_ascii_substrings() {
        let mut rows = vec![
            String::new(),
            "abc".into(),
            "DEF".into(),
            "c\0d".into(),
            "éAÉ".into(),
            "🦀".into(),
            "\0\0".into(),
            "AaAaA".into(),
            " ".into(),
        ];
        for i in 0..160 {
            rows.push(format!(
                "{}::{}",
                "x".repeat(i),
                if i % 13 == 0 { "abcDEF" } else { "name" }
            ));
        }
        rows.push("final".into());
        let labels = Labels::default();
        for term in [
            "",
            " ",
            "a",
            "AA",
            "aBC",
            "cd",
            "\0",
            "c\0D",
            "f\0c",
            "\0\0",
            "é",
            "É",
            "AÉ",
            "🦀",
            "X::",
            ":nAmE",
            "final",
            "miss",
            &"X".repeat(130),
        ] {
            let lower = term.to_ascii_lowercase();
            let direct = AsciiQuery::new(term);
            let expected: Vec<_> = rows
                .iter()
                .filter(|r| {
                    let hit = r.to_ascii_lowercase().contains(&lower);
                    assert_eq!(direct.as_ref().is_none_or(|q| q.matches(r)), hit);
                    hit
                })
                .collect();
            for offset in [0, 1, 7, rows.len(), usize::MAX] {
                let page = labels.page(
                    &rows,
                    String::as_str,
                    Some(term),
                    None::<fn(&String) -> bool>,
                    offset,
                    5,
                );
                assert_eq!(page.total, expected.len(), "{term:?}");
                assert_eq!(
                    page.items,
                    expected
                        .iter()
                        .copied()
                        .skip(offset)
                        .take(5)
                        .collect::<Vec<_>>(),
                    "{term:?}"
                );
            }
        }
    }

    #[test]
    fn unfiltered_pages_stay_lazy_and_filtered_hits_count_once() {
        let rows = [("x", 0), ("xx", 1), ("abc", 2), ("xxx", 3), ("x", 4)];
        let labels = Labels::default();
        for query in [None, Some("")] {
            let page = labels.page(
                &rows,
                |r| r.0,
                query,
                None::<fn(&(&str, i32)) -> bool>,
                usize::MAX,
                2,
            );
            assert!(page.items.is_empty());
            assert_eq!(page.total, rows.len());
        }
        assert!(labels.0.get().is_none());
        let page = labels.page(
            &rows,
            |r| r.0,
            Some("X"),
            Some(|r: &(&str, i32)| r.1 % 2 == 1),
            1,
            1,
        );
        assert_eq!(page.total, 2);
        assert_eq!(page.items, [&rows[3]]);
        let page = Page::scan(&rows, Some(|r: &(&str, i32)| r.1 % 2 == 0), 0, 1);
        assert_eq!(page.total, 3);
        assert_eq!(page.items, [&rows[0]]);
        let pool = Pool::new::<String>(&[], String::as_str);
        pool.visit("x", |_| panic!());
    }
}
