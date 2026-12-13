//! Стартовая шапка. Размер и переносы зависят от текущей ширины терминала.
use crate::markdown::{self, Row, Span, Style, Tone};
use unicode_width::UnicodeWidthStr;

const WORDMARK: [&str; 3] = [
    "█▀▀▄  ▄▀▀▀  ▄▀▀▄  █▀▀▄  █▀▀▀",
    "█▄▄▀  █     █  █  █  █  █▀▀ ",
    "█ ▀▄  ▀▄▄▄  ▀▄▄▀  █▄▄▀  █▄▄▄",
];
const MONOGRAM: [&str; 3] = ["█▀▀▄", "█▄▄▀", "█ ▀▄"];

pub(crate) struct Welcome {
    pub provider: String,
    pub model: String,
    pub path: String,
}

fn span(text: &str, tone: Tone, bold: bool) -> Span {
    markdown::span(
        text,
        Style {
            tone,
            bold,
            ..Style::default()
        },
    )
}

impl Welcome {
    pub fn rows(&self, width: usize) -> Vec<Row> {
        let logo = match width {
            70.. => Some(WORDMARK),
            36.. => Some(MONOGRAM),
            _ => None,
        };
        let mut rows = Vec::new();
        let pad = logo.map_or(0, |art| art[0].width() + 10);
        let mut title = vec![
            span("rcode", Tone::Normal, true),
            span(
                concat!("  v", env!("CARGO_PKG_VERSION")),
                Tone::Muted,
                false,
            ),
        ];
        if logo.is_none() {
            title.insert(0, span("❯_ ", Tone::Accent, true));
        }
        let route = vec![
            span(&self.provider, Tone::Accent, false),
            span(" / ", Tone::Muted, false),
            span(&self.model, Tone::Normal, true),
        ];
        for line in [title, route, vec![span(&self.path, Tone::Muted, false)]] {
            rows.extend(markdown::wrap(&line, &[], width.saturating_sub(pad)));
        }
        if let Some(art) = logo {
            for (i, row) in rows.iter_mut().enumerate() {
                let mut prefix = if i < 3 {
                    vec![
                        span("  ", Tone::Normal, false),
                        span(art[i], Tone::Palette([87, 81, 75][i]), false),
                        span(
                            if i == 2 { " ▄▄" } else { "   " },
                            Tone::Palette(121),
                            false,
                        ),
                    ]
                } else {
                    vec![span(&" ".repeat(pad - 5), Tone::Normal, false)]
                };
                prefix.push(span("  │  ", Tone::Muted, false));
                row.search_prefix = prefix.iter().map(|s| s.text.len()).sum();
                row.spans.splice(..0, prefix);
            }
        }
        let mut hints = Vec::new();
        for (command, label, minimum) in [
            ("/", "меню", 26),
            ("/model", "модель", 42),
            ("/vision", "изображения", 82),
            ("/effort", "глубина", 60),
            ("/help", "справка", 15),
        ] {
            if width >= minimum {
                hints.push(span(
                    if hints.is_empty() { "  " } else { "   " },
                    Tone::Normal,
                    false,
                ));
                hints.push(span(command, Tone::Accent, true));
                hints.push(span(&format!(" {label}"), Tone::Muted, false));
            }
        }
        if !hints.is_empty() {
            if logo.is_some() {
                rows.push(Row::default());
            }
            rows.push(Row {
                spans: hints,
                ..Row::default()
            });
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn welcome_reflows_unicode_without_losing_metadata_or_exceeding_width() {
        let w = Welcome {
            provider: "local".into(),
            model: "模型-🦀-128k".into(),
            path: "/tmp/проекты/長い名前/путь-с-длинным-названием".into(),
        };
        for width in 0..=140 {
            let rows = w.rows(width);
            let mut searchable = String::new();
            for row in rows {
                let text = row.text();
                assert!(text.width() <= width, "{width}: {text:?}");
                searchable.push_str(&text[row.search_prefix..]);
            }
            if width >= 2 {
                assert!(searchable.contains(&w.path), "{width}: {searchable}");
                assert!(searchable.contains("local / 模型-🦀-128k"));
                assert!(!searchable.contains('█'));
            }
        }
    }
}
