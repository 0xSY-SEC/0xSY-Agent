//! Segmented system prompt (design doc §3.2 / §4.1).
//!
//! The prompt is a list of sections split into a **static** prefix (identity, system rules,
//! working habits, tool conventions, style — identical for every session with the same tool
//! set) and a **dynamic** suffix (session guidance, memory, environment, git status — varies
//! per session). Providers put an ephemeral cache breakpoint at the end of the static prefix
//! so it can be reused across turns, and [`SYSTEM_PROMPT_DYNAMIC_BOUNDARY`] marks the split.

use std::fmt;

/// Marker placed between the static (cacheable) and dynamic (per-session) prompt sections.
///
/// It is a sentinel only: providers skip it when building `system` blocks and use it as the
/// boundary between cached and uncached blocks.
pub const SYSTEM_PROMPT_DYNAMIC_BOUNDARY: &str = "__SYSTEM_PROMPT_DYNAMIC_BOUNDARY__";

/// A system prompt split into static (cacheable) and dynamic (per-session) sections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemPrompt {
    static_sections: Vec<String>,
    dynamic_sections: Vec<String>,
}

impl SystemPrompt {
    pub fn new() -> Self {
        Self::default()
    }

    /// A prompt made of a single static section (useful for tests and auxiliary calls such as
    /// conversation summarization).
    pub fn from_text(text: impl Into<String>) -> Self {
        Self { static_sections: vec![text.into()], dynamic_sections: Vec::new() }
    }

    /// Append a static (cacheable) section. Blank sections are ignored so conditional
    /// sections can be pushed without `if` guards around the call.
    pub fn push_static(&mut self, section: impl Into<String>) {
        let section = section.into();
        if !section.trim().is_empty() {
            self.static_sections.push(section);
        }
    }

    /// Insert a static section at the very front of the cacheable prefix (used by session
    /// modes that replace the default role, e.g. 「指挥」 commander sessions).
    pub fn prepend_static(&mut self, section: impl Into<String>) {
        let section = section.into();
        if !section.trim().is_empty() {
            self.static_sections.insert(0, section);
        }
    }

    /// Append a dynamic (per-session) section. Blank sections are ignored.
    pub fn push_dynamic(&mut self, section: impl Into<String>) {
        let section = section.into();
        if !section.trim().is_empty() {
            self.dynamic_sections.push(section);
        }
    }

    pub fn static_sections(&self) -> &[String] {
        &self.static_sections
    }

    pub fn dynamic_sections(&self) -> &[String] {
        &self.dynamic_sections
    }

    pub fn is_empty(&self) -> bool {
        self.static_sections.is_empty() && self.dynamic_sections.is_empty()
    }

    /// The static prefix and the dynamic suffix, without the boundary marker.
    pub fn split_at_boundary(&self) -> (&[String], &[String]) {
        (&self.static_sections, &self.dynamic_sections)
    }

    /// Flat section list: the static sections, then [`SYSTEM_PROMPT_DYNAMIC_BOUNDARY`] (when
    /// there are dynamic sections), then the dynamic sections.
    pub fn sections(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.static_sections.iter().map(String::as_str).collect();
        if !self.dynamic_sections.is_empty() {
            out.push(SYSTEM_PROMPT_DYNAMIC_BOUNDARY);
        }
        out.extend(self.dynamic_sections.iter().map(String::as_str));
        out
    }

    /// Render the prompt as one string, sections joined by blank lines.
    pub fn render(&self) -> String {
        self.sections().join("\n\n")
    }
}

impl fmt::Display for SystemPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl From<&str> for SystemPrompt {
    fn from(text: &str) -> Self {
        Self::from_text(text.to_string())
    }
}

impl From<String> for SystemPrompt {
    fn from(text: String) -> Self {
        Self::from_text(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundary_sits_between_static_and_dynamic_sections() {
        let mut prompt = SystemPrompt::new();
        prompt.push_static("static one");
        prompt.push_static("static two");
        prompt.push_dynamic("dynamic one");
        prompt.push_dynamic("  "); // blank sections are dropped
        prompt.push_dynamic("dynamic two");

        assert_eq!(prompt.static_sections().len(), 2);
        assert_eq!(prompt.dynamic_sections().len(), 2);

        let sections = prompt.sections();
        assert_eq!(
            sections,
            vec![
                "static one",
                "static two",
                SYSTEM_PROMPT_DYNAMIC_BOUNDARY,
                "dynamic one",
                "dynamic two"
            ]
        );
        let boundary = sections.iter().position(|s| *s == SYSTEM_PROMPT_DYNAMIC_BOUNDARY).unwrap();
        assert_eq!(boundary, prompt.static_sections().len());
        assert!(boundary > 0 && boundary < sections.len() - 1);
    }

    #[test]
    fn boundary_marker_is_omitted_without_dynamic_sections() {
        let prompt = SystemPrompt::from("only static");
        assert_eq!(prompt.sections(), vec!["only static"]);
        assert_eq!(prompt.render(), "only static");
        assert_eq!(prompt.to_string(), "only static");
        assert!(!prompt.render().contains(SYSTEM_PROMPT_DYNAMIC_BOUNDARY));
    }

    #[test]
    fn render_joins_sections_in_order() {
        let mut prompt = SystemPrompt::new();
        prompt.push_static("a");
        prompt.push_dynamic("b");
        assert_eq!(prompt.render(), format!("a\n\n{SYSTEM_PROMPT_DYNAMIC_BOUNDARY}\n\nb"));
        assert_eq!(prompt.split_at_boundary(), (&["a".to_string()][..], &["b".to_string()][..]));
    }
}
