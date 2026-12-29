use super::OperationDef;
use memchr::memmem::Finder;
use std::ops::Range;

struct Fields {
    id: Range<usize>,
    operation: Range<usize>,
    tool: Range<usize>,
    category: Range<usize>,
    description: Range<usize>,
    effects: Range<usize>,
}

impl Fields {
    fn score(&self, text: &str, terms: &[&str]) -> usize {
        let id = &text[self.id.clone()];
        let op = &text[self.operation.clone()];
        let mut score = 0;
        for &term in terms {
            score += if op == term || id == term {
                20
            } else if op.contains(term) {
                8
            } else if &text[self.tool.clone()] == term || &text[self.category.clone()] == term {
                6
            } else if id.contains(term) {
                5
            } else if text[self.description.clone()].contains(term)
                || text[self.effects.clone()].contains(term)
            {
                2
            } else {
                return 0;
            };
        }
        score
    }
}

pub(super) struct SearchIndex {
    text: String,
    rows: Vec<Fields>,
}

impl SearchIndex {
    pub(super) fn new(entries: &[OperationDef]) -> Self {
        let mut text = String::new();
        let mut push = |value: &str| {
            let start = text.len();
            text.push_str(&value.to_lowercase());
            let end = text.len();
            text.push('\0');
            start..end
        };
        let rows = entries
            .iter()
            .map(|entry| Fields {
                id: push(&entry.id),
                operation: push(&entry.operation),
                tool: push(&entry.tool),
                category: push(&entry.category),
                description: push(&entry.description),
                effects: push(&entry.effects),
            })
            .collect();
        Self { text, rows }
    }

    pub(super) fn matches<'a>(
        &self,
        entries: &'a [OperationDef],
        terms: &[&str],
        category: Option<&str>,
        members: Option<&[usize]>,
    ) -> Vec<(usize, &'a OperationDef)> {
        let mut hits = Vec::new();
        let mut check = |i: usize| {
            let score = self.rows[i].score(&self.text, terms);
            if score > 0 {
                hits.push((score, &entries[i]));
            }
        };
        let probe = terms
            .iter()
            .copied()
            .max_by_key(|t| t.len())
            .unwrap_or_default();
        if let Some(members) = members {
            for &i in members {
                check(i);
            }
        } else if category.is_some() || probe.len() < 3 {
            for (i, entry) in entries.iter().enumerate() {
                if category.is_none_or(|c| entry.category == c) {
                    check(i);
                }
            }
        } else {
            let finder = Finder::new(probe);
            let mut next = 0;
            let mut start = 0;
            while let Some(offset) = finder.find(&self.text.as_bytes()[start..]) {
                let at = start + offset;
                let i = next + self.rows[next..].partition_point(|row| row.effects.end < at);
                check(i);
                start = self.rows[i].effects.end + 1;
                next = i + 1;
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::{help_with, OPERATIONS};
    use serde_json::json;

    #[test]
    fn candidate_scan_agrees_with_full_scoring() {
        let entries = OPERATIONS.as_slice();
        let index = SearchIndex::new(entries);
        let mut queries = vec![
            "list",
            "type",
            "session",
            "symbols",
            "no_such_term",
            "pdb pdb",
            "tool name",
            "list symbols",
            "pdb list",
            "cli",
            "λ中",
            "résumé",
            "static.",
            "a",
            "er",
        ];
        queries.extend(entries.iter().map(|entry| entry.id.as_str()));
        for query in queries {
            let terms: Vec<_> = query.split_whitespace().collect();
            let filtered: Vec<_> = index
                .matches(entries, &terms, None, None)
                .into_iter()
                .map(|(s, e)| (s, e.id.as_str()))
                .collect();
            let all: Vec<_> = index
                .rows
                .iter()
                .zip(entries)
                .filter_map(|(row, entry)| {
                    let s = row.score(&index.text, &terms);
                    (s > 0).then_some((s, entry.id.as_str()))
                })
                .collect();
            assert_eq!(filtered, all, "{query}");
        }
    }

    #[test]
    fn ranking_preserves_boundaries_weights_and_unicode() {
        let mut entry = OPERATIONS[0].clone();
        entry.category = "Books".into();
        entry.tool = "Review".into();
        entry.operation = "Lookup".into();
        entry.id = "Books.Review.Lookup".into();
        entry.description = "Café Kite".into();
        entry.effects = "Écho".into();
        let entries = [entry];
        let index = SearchIndex::new(&entries);
        for (term, score) in [
            ("lookup", 20),
            ("books.review.lookup", 20),
            ("ook", 8),
            ("books", 6),
            ("review", 6),
            ("view.", 5),
            ("café", 2),
            ("kite", 2),
            ("écho", 2),
            ("kiteécho", 0),
            ("lookupbooks", 0),
        ] {
            assert_eq!(index.rows[0].score(&index.text, &[term]), score, "{term}");
        }
        assert_eq!(
            index.rows[0].score(&index.text, &["kite", "lookup", "review", "kite"]),
            30
        );
        let request = serde_json::from_value(json!({"query":"CAFÉ\u{2003}KITE"})).unwrap();
        assert_eq!(help_with(&entries, request).unwrap()["total"], 1);
    }
}
