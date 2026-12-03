//! Offline HTML5 tokenization and bounded static message-content collection.
//! This deliberately does not create a browser DOM, execute scripts, calculate CSS or fetch resources.
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, states::RawKind,
};
use std::cell::RefCell;

const MAX_TOKENS: usize = 50_000;
const MAX_ELEMENTS: usize = 15_000;
const MAX_ATTRIBUTES_PER_ELEMENT: usize = 128;
const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_DIAGNOSTICS: usize = 100;

#[derive(Debug, Clone, Default)]
pub struct ParsedHtml {
    pub urls: Vec<HtmlUrl>,
    pub links: Vec<HtmlLink>,
    pub forms: Vec<HtmlForm>,
    pub observations: Vec<HtmlObservation>,
    pub text_nodes: String,
    /// Tokenizer text outside and inside blockquotes, separated conservatively.
    pub current_text_nodes: String,
    pub quoted_text_nodes: String,
    pub base_href: Option<String>,
    pub diagnostics: Vec<String>,
    pub diagnostics_omitted: usize,
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct HtmlUrl {
    pub value: String,
    pub context: String,
    pub resource_type: Option<String>,
    /// Range of the attribute value in the decoded HTML source (UTF-8 bytes).
    /// For srcset-derived candidates this identifies the containing srcset value,
    /// not an individual candidate.
    pub source_attribute_range_utf8_bytes: Option<std::ops::Range<usize>>,
    pub source_attribute_name: Option<String>,
    pub source_attribute_raw_value: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HtmlLink {
    pub element: String,
    pub href: String,
    pub display_text: String,
    pub href_source_range_utf8_bytes: Option<std::ops::Range<usize>>,
    pub raw_href_value: Option<String>,
    /// Text-content interval in ParsedHtml::text_nodes; it is a derived-text
    /// coordinate, not an HTML source span.
    pub display_text_range_utf8_bytes: Option<std::ops::Range<usize>>,
    display_text_start_utf8_byte: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct HtmlForm {
    pub action: Option<String>,
    pub method: Option<String>,
    pub inputs: Vec<FormInput>,
    pub labels: Vec<HtmlLabel>,
    pub submit_controls: Vec<String>,
    pub action_overrides: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HtmlLabel {
    pub for_attribute: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct FormInput {
    pub input_type: Option<String>,
    pub name: Option<String>,
    pub has_value_attribute: bool,
}

#[derive(Debug, Clone)]
pub struct HtmlObservation {
    pub kind: String,
    pub value: String,
    pub context: String,
}

#[derive(Default)]
struct Collector {
    parsed: RefCell<ParsedHtml>,
    anchors: RefCell<Vec<usize>>,
    forms: RefCell<Vec<usize>>,
    labels: RefCell<Vec<(usize, usize)>>,
    suppress_text: RefCell<Vec<String>>,
    blockquote_depth: RefCell<usize>,
    token_count: RefCell<usize>,
    element_count: RefCell<usize>,
    source_tags: Vec<SourceTag>,
    source_tag_cursor: RefCell<usize>,
    source_mapping_valid: RefCell<bool>,
}

#[derive(Default)]
struct SourceTag {
    name: String,
    attributes: std::collections::BTreeMap<String, SourceAttribute>,
}

#[derive(Clone)]
struct SourceAttribute {
    range: std::ops::Range<usize>,
    raw_value: String,
}

impl TokenSink for Collector {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        let token_count = {
            let mut count = self.token_count.borrow_mut();
            *count += 1;
            *count
        };
        if token_count > MAX_TOKENS {
            self.parsed.borrow_mut().complete = false;
            return TokenSinkResult::Continue;
        }
        match token {
            Token::ParseError(error) => {
                let mut parsed = self.parsed.borrow_mut();
                if parsed.diagnostics.len() < MAX_DIAGNOSTICS {
                    parsed.diagnostics.push(error.to_string());
                } else {
                    parsed.diagnostics_omitted += 1;
                }
            }
            Token::CommentToken(comment) => {
                self.observation("html_comment", comment.as_ref(), "comment");
            }
            Token::CharacterTokens(text) => {
                if self.suppress_text.borrow().is_empty() {
                    let text = text.as_ref();
                    let mut parsed = self.parsed.borrow_mut();
                    if parsed.text_nodes.len() + text.len() <= MAX_TEXT {
                        parsed.text_nodes.push_str(text);
                        if *self.blockquote_depth.borrow() > 0 {
                            parsed.quoted_text_nodes.push_str(text);
                        } else {
                            parsed.current_text_nodes.push_str(text);
                        }
                        if let Some(index) = self.anchors.borrow().last().copied()
                            && let Some(link) = parsed.links.get_mut(index)
                        {
                            link.display_text.push_str(text);
                        }
                        if let Some((form_index, label_index)) =
                            self.labels.borrow().last().copied()
                            && let Some(label) = parsed
                                .forms
                                .get_mut(form_index)
                                .and_then(|form| form.labels.get_mut(label_index))
                        {
                            label.text.push_str(text);
                        }
                    } else {
                        parsed.complete = false;
                    }
                }
            }
            Token::TagToken(tag) => {
                let name = tag.name.to_string().to_ascii_lowercase();
                let is_start = tag.kind == TagKind::StartTag;
                if is_start {
                    let count = {
                        let mut count = self.element_count.borrow_mut();
                        *count += 1;
                        *count
                    };
                    if count > MAX_ELEMENTS {
                        self.parsed.borrow_mut().complete = false;
                        return TokenSinkResult::Continue;
                    }
                    if tag.attrs.len() > MAX_ATTRIBUTES_PER_ELEMENT {
                        self.observation("html_attribute_limit", &name, "element");
                    }
                    let attrs: std::collections::BTreeMap<String, String> = tag
                        .attrs
                        .iter()
                        .take(MAX_ATTRIBUTES_PER_ELEMENT)
                        .map(|attr| {
                            (
                                attr.name.local.to_string().to_ascii_lowercase(),
                                attr.value.to_string(),
                            )
                        })
                        .collect();
                    let source_attributes = self.source_attributes_for(&name);
                    self.start_tag(&name, &attrs, &source_attributes, tag.self_closing);
                    if name == "blockquote" && !tag.self_closing {
                        *self.blockquote_depth.borrow_mut() += 1;
                    }
                    if !tag.self_closing && name == "script" {
                        self.suppress_text.borrow_mut().push(name.clone());
                        return TokenSinkResult::RawData(RawKind::ScriptData);
                    }
                    if !tag.self_closing
                        && matches!(
                            name.as_str(),
                            "style" | "xmp" | "iframe" | "noembed" | "noframes"
                        )
                    {
                        self.suppress_text.borrow_mut().push(name.clone());
                        return TokenSinkResult::RawData(RawKind::Rawtext);
                    }
                } else {
                    self.end_tag(&name);
                    if name == "blockquote" {
                        let mut depth = self.blockquote_depth.borrow_mut();
                        *depth = depth.saturating_sub(1);
                    }
                }
            }
            Token::DoctypeToken(_) | Token::NullCharacterToken | Token::EOFToken => {}
        }
        TokenSinkResult::Continue
    }
}

impl Collector {
    fn source_attributes_for(
        &self,
        name: &str,
    ) -> std::collections::BTreeMap<String, SourceAttribute> {
        if !*self.source_mapping_valid.borrow() {
            return std::collections::BTreeMap::new();
        }
        let mut cursor = self.source_tag_cursor.borrow_mut();
        match self.source_tags.get(*cursor) {
            Some(tag) if tag.name == name => {
                *cursor += 1;
                tag.attributes.clone()
            }
            _ => {
                // Do not resynchronise by searching for a later matching name: repeated
                // tags could then receive another element's source range.
                *self.source_mapping_valid.borrow_mut() = false;
                std::collections::BTreeMap::new()
            }
        }
    }

    fn observation(&self, kind: &str, value: &str, context: &str) {
        let mut parsed = self.parsed.borrow_mut();
        if parsed.observations.len() < MAX_ELEMENTS {
            parsed.observations.push(HtmlObservation {
                kind: kind.into(),
                value: value.chars().take(4096).collect(),
                context: context.into(),
            });
        } else {
            parsed.complete = false;
        }
    }

    fn start_tag(
        &self,
        name: &str,
        attrs: &std::collections::BTreeMap<String, String>,
        source_attributes: &std::collections::BTreeMap<String, SourceAttribute>,
        self_closing: bool,
    ) {
        let mut parsed = self.parsed.borrow_mut();
        if name == "base"
            && parsed.base_href.is_none()
            && let Some(href) = attrs.get("href")
        {
            parsed.base_href = Some(href.clone());
        }
        let url = |key: &str| attrs.get(key).cloned();
        if matches!(name, "script" | "iframe" | "object" | "embed") {
            parsed.observations.push(HtmlObservation {
                kind: "active_content_declaration".into(),
                value: name.into(),
                context: "static HTML element; no content was executed or loaded".into(),
            });
        }
        macro_rules! push_url {
            ($value:expr, $context:expr, $resource:expr, $attribute:expr $(,)?) => {
                parsed.urls.push(HtmlUrl {
                    value: $value,
                    context: $context.into(),
                    resource_type: $resource.map(|value| value.to_string()),
                    source_attribute_name: Some($attribute.into()),
                    source_attribute_range_utf8_bytes: source_attributes
                        .get($attribute)
                        .map(|source| source.range.clone()),
                    source_attribute_raw_value: source_attributes
                        .get($attribute)
                        .map(|source| source.raw_value.clone()),
                });
            };
        }
        match name {
            "base" => {
                if let Some(href) = url("href") {
                    push_url!(href, "html_base_href", None::<&str>, "href");
                }
            }
            "a" | "area" => {
                if let Some(href) = url("href") {
                    let idx = parsed.links.len();
                    let display_start = parsed.text_nodes.len();
                    parsed.links.push(HtmlLink {
                        element: name.into(),
                        href: href.clone(),
                        display_text: if name == "area" {
                            attrs.get("alt").cloned().unwrap_or_default()
                        } else {
                            String::new()
                        },
                        href_source_range_utf8_bytes: source_attributes
                            .get("href")
                            .map(|source| source.range.clone()),
                        raw_href_value: source_attributes
                            .get("href")
                            .map(|source| source.raw_value.clone()),
                        display_text_range_utf8_bytes: None,
                        display_text_start_utf8_byte: (name == "a" && !self_closing)
                            .then_some(display_start),
                    });
                    push_url!(
                        href,
                        if name == "area" {
                            "html_area_href"
                        } else {
                            "html_href"
                        },
                        None::<&str>,
                        "href",
                    );
                    if name == "a" && !self_closing {
                        self.anchors.borrow_mut().push(idx);
                    }
                }
            }
            "form" => {
                let action = url("action");
                let idx = parsed.forms.len();
                parsed.forms.push(HtmlForm {
                    action: action.clone(),
                    method: url("method"),
                    inputs: Vec::new(),
                    labels: Vec::new(),
                    submit_controls: Vec::new(),
                    action_overrides: Vec::new(),
                });
                self.forms.borrow_mut().push(idx);
                if let Some(action) = action {
                    push_url!(action, "html_form_action", Some("form"), "action");
                }
            }
            "input" => {
                if let Some(form_idx) = self.forms.borrow().last().copied()
                    && let Some(form) = parsed.forms.get_mut(form_idx)
                {
                    let input_type = url("type");
                    form.inputs.push(FormInput {
                        input_type: input_type.clone(),
                        name: url("name"),
                        has_value_attribute: attrs.contains_key("value"),
                    });
                    if input_type.as_deref().is_some_and(|v| {
                        matches!(v.to_ascii_lowercase().as_str(), "submit" | "image")
                    }) {
                        form.submit_controls.push("input".into());
                    }
                    if let Some(action) = url("formaction") {
                        form.action_overrides.push(action.clone());
                        push_url!(
                            action,
                            "html_form_action_override",
                            Some("input"),
                            "formaction"
                        );
                    }
                }
                if url("type").is_some_and(|v| v.eq_ignore_ascii_case("password")) {
                    parsed.observations.push(HtmlObservation {
                        kind: "password_input_field".into(),
                        value: "type=password".into(),
                        context: "input element".into(),
                    });
                }
            }
            "button" => {
                if let Some(form_idx) = self.forms.borrow().last().copied()
                    && let Some(form) = parsed.forms.get_mut(form_idx)
                {
                    let button_type = url("type");
                    if button_type
                        .as_deref()
                        .is_none_or(|v| v.eq_ignore_ascii_case("submit"))
                    {
                        form.submit_controls.push("button".into());
                    }
                    if let Some(action) = url("formaction") {
                        form.action_overrides.push(action.clone());
                        push_url!(
                            action,
                            "html_form_action_override",
                            Some("button"),
                            "formaction"
                        );
                    }
                }
            }
            "label" => {
                if let Some(form_idx) = self.forms.borrow().last().copied()
                    && let Some(form) = parsed.forms.get_mut(form_idx)
                {
                    let label_idx = form.labels.len();
                    form.labels.push(HtmlLabel {
                        for_attribute: url("for"),
                        text: String::new(),
                    });
                    self.labels.borrow_mut().push((form_idx, label_idx));
                }
            }
            _ => {}
        }
        // Attribute-level mappings are attached after token-derived observations are
        // emitted. html5ever remains authoritative for element and decoded-value
        // interpretation; the bounded lexical pass only supplies locations and is
        // accepted only while its start-tag sequence agrees exactly.
        let first_url = parsed.urls.len();
        let _ = first_url;
        match name {
            "img" => {
                if let Some(src) = url("src") {
                    push_url!(src, "html_image_src", Some("image"), "src");
                }
                if let Some(srcset) = url("srcset") {
                    for candidate in parse_srcset(&srcset) {
                        push_url!(candidate, "html_image_srcset", Some("image"), "srcset");
                    }
                }
                if let (Some(width), Some(height)) = (
                    url("width").and_then(|v| v.parse::<u32>().ok()),
                    url("height").and_then(|v| v.parse::<u32>().ok()),
                ) && width <= 1
                    && height <= 1
                {
                    parsed.observations.push(HtmlObservation {
                        kind: "small_declared_image_dimensions".into(),
                        value: format!("{width}x{height}"),
                        context: "static img width/height attributes".into(),
                    });
                }
            }
            "source" => {
                if let Some(src) = url("src") {
                    push_url!(src, "html_media_source", Some("media"), "src");
                }
                if let Some(srcset) = url("srcset") {
                    for candidate in parse_srcset(&srcset) {
                        push_url!(
                            candidate,
                            "html_source_srcset",
                            Some("image_or_media"),
                            "srcset"
                        );
                    }
                }
            }
            "video" => {
                if let Some(src) = url("src") {
                    push_url!(src, "html_media_source", Some("media"), "src");
                }
                if let Some(poster) = url("poster") {
                    push_url!(poster, "html_video_poster", Some("image"), "poster");
                }
            }
            "audio" | "track" | "embed" | "iframe" | "script" => {
                if let Some(src) = url("src") {
                    push_url!(src, "html_resource", Some(name), "src");
                }
            }
            "object" => {
                if let Some(data) = url("data") {
                    push_url!(
                        data,
                        "html_object_data",
                        Some("embedded_document_or_object"),
                        "data",
                    );
                }
            }
            "link" => {
                if let Some(href) = url("href") {
                    let rel = url("rel").unwrap_or_default();
                    push_url!(href, "html_link_resource", Some(&rel), "href");
                }
            }
            "meta" => {
                if let Some(content) = url("content") {
                    let key = url("name")
                        .or_else(|| url("property"))
                        .unwrap_or_else(|| "meta".into());
                    parsed.observations.push(HtmlObservation {
                        kind: "html_metadata".into(),
                        value: content,
                        context: key,
                    });
                }
            }
            _ => {}
        }
        if attrs.contains_key("hidden")
            || attrs
                .get("aria-hidden")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            parsed.observations.push(HtmlObservation {
                kind: "hidden_content_declaration".into(),
                value: name.into(),
                context: "hidden or aria-hidden attribute; computed visibility is unknown".into(),
            });
        }
        if let Some(style) = attrs.get("style") {
            let lower = style.to_ascii_lowercase();
            if lower.split(';').any(|item| {
                item.split_once(':').is_some_and(|(key, value)| {
                    matches!(key.trim(), "display" | "visibility")
                        && matches!(value.trim(), "none" | "hidden" | "collapse")
                })
            }) {
                parsed.observations.push(HtmlObservation {kind:"hidden_content_declaration".into(), value:style.chars().take(1024).collect(), context:"inline style declaration; CSS cascade and computed visibility are not evaluated".into()});
            }
        }
        for (attr, resource_type) in [
            ("background", "background_image"),
            ("poster", "media_poster"),
        ] {
            if name != "video"
                && let Some(value) = url(attr)
            {
                push_url!(value, "html_resource_attribute", Some(resource_type), attr);
            }
        }
    }

    fn end_tag(&self, name: &str) {
        if name == "a"
            && let Some(index) = self.anchors.borrow_mut().pop()
        {
            let text_end = self.parsed.borrow().text_nodes.len();
            if let Some(link) = self.parsed.borrow_mut().links.get_mut(index)
                && let Some(text_start) = link.display_text_start_utf8_byte.take()
            {
                link.display_text_range_utf8_bytes = Some(text_start..text_end);
            }
        }
        if name == "form" {
            self.forms.borrow_mut().pop();
            self.labels.borrow_mut().clear();
        }
        if name == "label" {
            self.labels.borrow_mut().pop();
        }
        if matches!(
            name,
            "script" | "style" | "xmp" | "iframe" | "noembed" | "noframes"
        ) {
            let mut suppress = self.suppress_text.borrow_mut();
            if suppress.last().is_some_and(|current| current == name) {
                suppress.pop();
            }
        }
    }
}

pub fn parse(input: &str) -> ParsedHtml {
    let source_tags = scan_source_start_tags(input);
    let collector = Collector {
        parsed: RefCell::new(ParsedHtml {
            complete: true,
            ..ParsedHtml::default()
        }),
        source_tags,
        source_mapping_valid: RefCell::new(true),
        ..Collector::default()
    };
    let tokenizer = Tokenizer::new(collector, Default::default());
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(input));
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    let mut parsed = tokenizer.sink.parsed.into_inner();
    if *tokenizer.sink.token_count.borrow() > MAX_TOKENS
        || *tokenizer.sink.element_count.borrow() > MAX_ELEMENTS
    {
        parsed.complete = false;
    }
    if !*tokenizer.sink.source_mapping_valid.borrow()
        || *tokenizer.sink.source_tag_cursor.borrow() != tokenizer.sink.source_tags.len()
    {
        if parsed.diagnostics.len() < MAX_DIAGNOSTICS {
            parsed
                .diagnostics
                .push("html_source_location_alignment_unavailable".into());
        } else {
            parsed.diagnostics_omitted += 1;
        }
    }
    parsed
}

/// Bounded lexical location pass for source coordinates only. Parsed structure and
/// decoded values always come from html5ever. A location is used only while this
/// pass and the authoritative start-tag stream remain in strict sequence agreement.
fn scan_source_start_tags(input: &str) -> Vec<SourceTag> {
    let bytes = input.as_bytes();
    let mut tags = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && tags.len() <= MAX_ELEMENTS {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if bytes.get(i..i + 4) == Some(b"<!--") {
            i = find_bytes(bytes, i + 4, b"-->").map_or(bytes.len(), |at| at + 3);
            continue;
        }
        if bytes.get(i + 1).is_none_or(|b| !b.is_ascii_alphabetic()) {
            i += 1;
            continue;
        }
        i += 1;
        let name_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b':')
        {
            i += 1;
        }
        let name = input[name_start..i].to_ascii_lowercase();
        let mut attributes = std::collections::BTreeMap::new();
        let mut terminated = false;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'>' {
                i += 1;
                terminated = true;
                break;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'>') {
                i += 2;
                terminated = true;
                break;
            }
            let attr_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'>' | b'/')
            {
                i += 1;
            }
            if attr_start == i {
                i += 1;
                continue;
            }
            let attr_name = input[attr_start..i].to_ascii_lowercase();
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let mut value_range = i..i;
            if bytes.get(i) == Some(&b'=') {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && matches!(bytes[i], b'\'' | b'"') {
                    let quote = bytes[i];
                    i += 1;
                    let start = i;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    value_range = start..i;
                    if i < bytes.len() {
                        i += 1;
                    }
                } else {
                    let start = i;
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    value_range = start..i;
                }
            }
            // HTML ignores duplicate attributes after the first occurrence.
            let raw_value = input[value_range.clone()].to_owned();
            attributes.entry(attr_name).or_insert(SourceAttribute {
                range: value_range,
                raw_value,
            });
        }
        if !terminated {
            break;
        }
        tags.push(SourceTag {
            name: name.clone(),
            attributes,
        });
        if matches!(
            name.as_str(),
            "script" | "style" | "textarea" | "title" | "xmp" | "iframe" | "noembed" | "noframes"
        ) {
            let needle = format!("</{name}");
            if let Some(at) = find_ascii_case_insensitive(bytes, i, needle.as_bytes()) {
                i = at;
            }
        }
    }
    tags
}

fn find_bytes(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

fn find_ascii_case_insensitive(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|p| from + p)
}

fn parse_srcset(value: &str) -> Vec<String> {
    // Bounded support for conventional URL + optional descriptor candidates. Data URLs are
    // preserved as a single candidate when the comma is followed by no candidate whitespace.
    let mut result = Vec::new();
    let mut start = 0;
    let mut data_url = false;
    for (idx, ch) in value.char_indices() {
        if idx == start && value[idx..].to_ascii_lowercase().starts_with("data:") {
            data_url = true;
        }
        if ch == ','
            && (!data_url
                || value[idx + 1..].trim_start().starts_with("http")
                || value[idx + 1..].trim_start().starts_with('/'))
        {
            let candidate = value[start..idx]
                .trim()
                .split_ascii_whitespace()
                .next()
                .unwrap_or("");
            if !candidate.is_empty() {
                result.push(candidate.to_owned());
            }
            start = idx + ch.len_utf8();
            data_url = false;
            if result.len() >= 64 {
                break;
            }
        }
    }
    if result.len() < 64 {
        let candidate = value[start..]
            .trim()
            .split_ascii_whitespace()
            .next()
            .unwrap_or("");
        if !candidate.is_empty() {
            result.push(candidate.to_owned());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html5_tokenizer_recovers_quoted_and_unquoted_attributes_and_entities() {
        let parsed = parse(
            "<a href=https://example.test/path?x=1&amp;y=2 title='quoted > value'>First <b>label</a><img src=x.png>",
        );
        assert_eq!(parsed.links.len(), 1);
        assert_eq!(parsed.links[0].href, "https://example.test/path?x=1&y=2");
        assert_eq!(
            parsed.links[0].raw_href_value.as_deref(),
            Some("https://example.test/path?x=1&amp;y=2")
        );
        assert_eq!(parsed.links[0].display_text, "First label");
        assert!(
            parsed
                .urls
                .iter()
                .any(|url| url.value == "x.png" && url.context == "html_image_src")
        );
        assert!(parsed.complete);
    }

    #[test]
    fn source_locations_keep_repeated_attribute_occurrences_and_entity_source() {
        let input = "<a href='https://same.example.test/a&amp;b'>one</a><a href=https://same.example.test/a&amp;b>two</a>";
        let parsed = parse(input);
        assert_eq!(parsed.links.len(), 2);
        let first = parsed.links[0]
            .href_source_range_utf8_bytes
            .clone()
            .unwrap();
        let second = parsed.links[1]
            .href_source_range_utf8_bytes
            .clone()
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(&input[first], "https://same.example.test/a&amp;b");
        assert_eq!(&input[second], "https://same.example.test/a&amp;b");
        assert!(
            parsed
                .urls
                .iter()
                .filter(|url| url.context == "html_href")
                .all(|url| {
                    url.source_attribute_name.as_deref() == Some("href")
                        && url.source_attribute_range_utf8_bytes.is_some()
                })
        );
    }

    #[test]
    fn source_location_alignment_fails_closed_on_malformed_tag_ambiguity() {
        let parsed =
            parse("<a href='https://a.example.test' <a href='https://b.example.test'>B</a>");
        for link in parsed.links {
            if link.href.contains("b.example") {
                assert!(link.href_source_range_utf8_bytes.is_none());
            }
        }
    }

    #[test]
    fn collects_forms_resources_comments_and_ignores_script_and_style_text_nodes() {
        let parsed = parse(
            "<!-- comment --><form action=/submit method=post><label for=pwd>Password</label><input id=pwd name=pwd type=password value=secret><button formaction=/other>Send</button></form><script>https://script.example.test/a</script><style>https://style.example.test/a</style><img srcset='https://img.example.test/a 1x, https://img.example.test/b 2x' width=1 height=1>",
        );
        assert_eq!(parsed.forms.len(), 1);
        assert_eq!(parsed.forms[0].method.as_deref(), Some("post"));
        assert_eq!(parsed.forms[0].inputs[0].name.as_deref(), Some("pwd"));
        assert_eq!(parsed.forms[0].labels[0].text, "Password");
        assert_eq!(parsed.forms[0].action_overrides, ["/other"]);
        assert!(!parsed.text_nodes.contains("script.example"));
        assert!(!parsed.text_nodes.contains("style.example"));
        assert!(
            parsed
                .observations
                .iter()
                .any(|item| item.kind == "html_comment")
        );
        assert!(
            parsed
                .observations
                .iter()
                .any(|item| item.kind == "small_declared_image_dimensions")
        );
        assert_eq!(
            parsed
                .urls
                .iter()
                .filter(|item| item.context == "html_image_srcset")
                .count(),
            2
        );
    }

    #[test]
    fn blockquote_text_is_separated_from_unquoted_text_without_rendering() {
        let parsed = parse(
            "<p>Current instructions.</p><blockquote><p>Historical payment request.</p></blockquote><p>After quote.</p>",
        );
        assert!(parsed.current_text_nodes.contains("Current instructions."));
        assert!(parsed.current_text_nodes.contains("After quote."));
        assert!(
            !parsed
                .current_text_nodes
                .contains("Historical payment request.")
        );
        assert!(
            parsed
                .quoted_text_nodes
                .contains("Historical payment request.")
        );
        assert!(parsed.complete);
    }

    #[test]
    fn unclosed_anchor_does_not_claim_an_exact_derived_label_end() {
        let parsed = parse("<a href='/relative'>unfinished label");
        assert_eq!(parsed.links.len(), 1);
        assert_eq!(parsed.links[0].display_text, "unfinished label");
        assert!(parsed.links[0].display_text_range_utf8_bytes.is_none());
    }

    #[test]
    fn element_bound_marks_examination_incomplete() {
        let html = "<img>".repeat(MAX_ELEMENTS + 5);
        let parsed = parse(&html);
        assert!(!parsed.complete);
        assert!(parsed.urls.len() <= MAX_ELEMENTS);
    }
}
