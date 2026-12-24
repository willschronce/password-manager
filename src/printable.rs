// Text that came from somewhere else (a server, an imported file, a synced
// vault) can hold escape sequences that a terminal obeys, line breaks that fake
// extra rows, or marks that reverse what is shown.
pub fn printable(text: &str) -> String {
    text.chars().map(|c| if is_unsafe(c) { char::REPLACEMENT_CHARACTER } else { c }).collect()
}

fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_sequences_lose_their_escape() {
        for text in ["a\x1b]0;title\x07b", "\x1b[2J", "\x1b]52;c;aGk=\x1b\\", "a\u{9b}31mb"] {
            let shown = printable(text);
            assert!(!shown.chars().any(char::is_control), "still has one: {shown:?}");
        }
        assert_eq!(printable("a\x1b[31mb"), "a\u{FFFD}[31mb");
    }

    #[test]
    fn a_name_stays_on_one_line() {
        let text = "Bank\r\nEmail\u{85}x\u{2028}y\u{2029}z\tw\x08\x7f";
        let shown = printable(text);
        assert_eq!(shown.lines().count(), 1);
        assert_eq!(shown.chars().filter(|c| *c == '\u{FFFD}').count(), 8);
    }

    #[test]
    fn marks_that_change_the_reading_order_are_replaced() {
        let marks = "\u{61C}\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\
                     \u{2066}\u{2067}\u{2068}\u{2069}";
        assert!(printable(marks).chars().all(|c| c == '\u{FFFD}'));
    }

    #[test]
    fn ordinary_text_is_unchanged() {
        for text in ["My Bank (work)", "Café Zoë", "日本語", "שלום", "👩\u{200D}💻", ""]
        {
            assert_eq!(printable(text), text);
        }
    }
}
