//! Stage 5.2 UIA and visual element grounding (MVP).
//!
//! Resolves natural-language target descriptions against verified UIA `#N`
//! elements first, using Private-mode OCR observations strictly as
//! supplementary visual context. When no interactive UIA control exists,
//! coordinate grounding calculates frame-pixel and global-pixel centers from
//! verified OCR rectangles while keeping `#N` UIA IDs forbidden for OCR items
//! and requiring explicit target-window, bounds, and safety-confirmation
//! checks before any coordinate action may be planned.

use std::collections::HashSet;

use crate::lines::Line;
use crate::plan::Mapping;
use crate::privacy::{FrameGuard, OcrObservation, ProcessProbe, ScreenState, TargetBinding, WindowInfo};
use crate::protocol::{AxElement, Mode};
use crate::safety::{self, ConfirmPolicy};

pub const MIN_GROUND_CONFIDENCE: f32 = 0.45;
pub const AMBIGUITY_MARGIN: f32 = 0.08;
const INTERACTIVE_ROLES: [&str; 13] = [
    "button", "field", "link", "tab", "menuitem", "cell", "row", "checkbox", "radio", "combobox", "slider", "document",
    "terminal",
];

/// Returns whether a normalized UIA role represents an interactive control.
pub fn is_interactive_role(role: &str) -> bool {
    INTERACTIVE_ROLES.contains(&role)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroundSource {
    Uia,
    Ocr,
}

/// Request to resolve a target description against a [`ScreenState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundRequest {
    pub query: String,
    /// Optional expected `frame_seq` to detect stale snapshots fail-closed.
    pub expected_frame_seq: Option<u32>,
    /// Optional explicit role constraint (e.g. `"button"` or `"field"`).
    pub preferred_role: Option<String>,
    /// When true, prefer UIA controls and treat OCR-only visual hits as fallback.
    pub allow_ocr_fallback: bool,
}

impl GroundRequest {
    pub fn new(query: impl Into<String>) -> Self {
        GroundRequest {
            query: query.into(),
            expected_frame_seq: None,
            preferred_role: None,
            allow_ocr_fallback: true,
        }
    }
}

/// Ranked element candidate produced during grounding.
#[derive(Debug, Clone, PartialEq)]
pub struct GroundCandidate {
    pub source: GroundSource,
    /// Verified UIA `#N` reference when `source == GroundSource::Uia`; always `None` for OCR.
    pub uia_id: Option<u32>,
    pub role: String,
    pub label: String,
    pub rect_px: [i64; 4],
    pub center_px: [i64; 2],
    pub center_global: (f64, f64),
    pub confidence: f32,
    pub enabled: bool,
    pub interactive: bool,
    pub owner: TargetBinding,
    /// Supplementary OCR text overlapping this UIA control, if any.
    pub ocr_context: Option<String>,
}

/// Best verified UIA element match (`#N` remains the primary action reference).
#[derive(Debug, Clone, PartialEq)]
pub struct UiaMatch {
    pub uia_id: u32,
    pub element: AxElement,
    pub center_px: [i64; 2],
    pub center_global: (f64, f64),
    pub confidence: f32,
    pub enabled: bool,
    pub owner: TargetBinding,
    pub frame_seq: Option<u32>,
    pub ocr_context: Option<String>,
}

/// Coordinate-grounded visual element without UIA support.
///
/// Explicitly carries NO UIA `#N` identifier and cannot execute automatically;
/// converting this into a click requires target-window, bounds, and confirmation
/// checks via [`authorize_coordinate_action`].
#[derive(Debug, Clone, PartialEq)]
pub struct VisualTarget {
    pub label: String,
    pub role: String,
    pub rect_px: [i64; 4],
    pub center_px: [i64; 2],
    pub center_global: (f64, f64),
    pub confidence: f32,
    pub owner: TargetBinding,
    pub frame_seq: Option<u32>,
    pub requires_confirmation: bool,
}

/// Ambiguous resolution requiring user or planner clarification before acting.
#[derive(Debug, Clone, PartialEq)]
pub struct AmbiguousMatch {
    pub query: String,
    pub reason: String,
    pub clarification_prompt: String,
    pub candidates: Vec<GroundCandidate>,
}

/// Fail-closed rejection reasons for stale, invalid, or off-target grounding references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroundRejection {
    InvalidQuery,
    UnsupportedScope,
    InvalidScreenGeometry,
    FrameGuardTripped(String),
    TargetExitedOrReused,
    StaleFrame {
        expected: u32,
        actual: Option<u32>,
    },
    InvalidUiaId(u32),
    StaleElement(String),
}

impl std::fmt::Display for GroundRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroundRejection::InvalidQuery => write!(f, "empty or invalid target description"),
            GroundRejection::UnsupportedScope => write!(f, "grounding requires a Private-mode ScreenState"),
            GroundRejection::InvalidScreenGeometry => write!(f, "invalid ScreenState geometry"),
            GroundRejection::FrameGuardTripped(why) => write!(f, "frame guard tripped: {why}"),
            GroundRejection::TargetExitedOrReused => write!(f, "target process exited or pid was reused"),
            GroundRejection::StaleFrame { expected, actual } => {
                write!(f, "stale frame: expected {expected}, actual {actual:?}")
            }
            GroundRejection::InvalidUiaId(n) => write!(f, "invalid UIA element id #{n}"),
            GroundRejection::StaleElement(why) => write!(f, "stale element: {why}"),
        }
    }
}

/// Outcome of matching a natural-language description against `ScreenState`.
#[derive(Debug, Clone, PartialEq)]
pub enum GroundOutcome {
    /// Unambiguous verified UIA `#N` control.
    Uia(UiaMatch),
    /// Unambiguous visual text match without UIA support (context + coordinates only).
    VisualTarget(VisualTarget),
    /// Multiple plausible candidates too close in confidence; ask for clarification.
    Ambiguous(AmbiguousMatch),
    /// No candidate met minimum confidence.
    NoMatch { query: String },
    /// Fail-closed rejection (stale frame, exited target, invalid scope, etc.).
    Rejected(GroundRejection),
}

/// Policy context required to authorize a coordinate-grounded action from a [`VisualTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinateAuth {
    pub session_mode: Mode,
    pub action_mode: Mode,
    pub drive_consent: bool,
    pub confirm_policy: ConfirmPolicy,
    /// Explicit confirmation granted for this specific coordinate action.
    pub confirmed_by_user: bool,
    /// Safety policy requires confirmation before clicking OCR-only targets.
    pub require_confirmation: bool,
}

/// Verified coordinate action ready for standard client command execution.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedCoordinateClick {
    pub frame_seq: u32,
    pub center_px: [i64; 2],
    pub center_global: (f64, f64),
    pub owner: TargetBinding,
    pub line: Line,
}

#[derive(Debug, Clone)]
struct ParsedQuery {
    full_norm: String,
    core_norm: String,
    role_hint: Option<String>,
}

const ROLE_PHRASES: &[(&str, &str)] = &[
    ("radio button", "radio"),
    ("check box", "checkbox"),
    ("combo box", "combobox"),
    ("menu item", "menuitem"),
    ("text field", "field"),
    ("text box", "field"),
    ("search box", "field"),
    ("checkbox", "checkbox"),
    ("combobox", "combobox"),
    ("menuitem", "menuitem"),
    ("hyperlink", "link"),
    ("dropdown", "combobox"),
    ("textbox", "field"),
    ("button", "button"),
    ("slider", "slider"),
    ("radio", "radio"),
    ("field", "field"),
    ("input", "field"),
    ("edit", "field"),
    ("link", "link"),
    ("menu", "menuitem"),
    ("tab", "tab"),
    ("cell", "cell"),
    ("row", "row"),
    ("btn", "button"),
];

const VERB_PREFIXES: &[&str] = &[
    "click on ",
    "click ",
    "press on ",
    "press ",
    "tap on ",
    "tap ",
    "focus on ",
    "focus ",
    "select ",
    "open ",
];

fn normalize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = true;
    for ch in s.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn parse_query(query: &str, explicit_role: Option<&str>) -> Option<ParsedQuery> {
    let full_norm = normalize_text(query);
    if full_norm.is_empty() {
        return None;
    }
    let mut core = full_norm.as_str();
    for prefix in VERB_PREFIXES {
        if let Some(rest) = core.strip_prefix(prefix) {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                core = trimmed;
            }
            break;
        }
    }
    let mut role_hint = explicit_role.map(normalize_text);
    let mut core_owned = core.to_string();
    for &(phrase, mapped_role) in ROLE_PHRASES {
        if let Some(rest) = core_owned.strip_suffix(&format!(" {phrase}"))
            && !rest.trim().is_empty()
        {
            role_hint.get_or_insert_with(|| mapped_role.to_string());
            core_owned = rest.trim().to_string();
            break;
        }
        if let Some(rest) = core_owned.strip_prefix(&format!("{phrase} "))
            && !rest.trim().is_empty()
        {
            role_hint.get_or_insert_with(|| mapped_role.to_string());
            core_owned = rest.trim().to_string();
            break;
        }
    }
    Some(ParsedQuery {
        full_norm,
        core_norm: core_owned,
        role_hint,
    })
}

fn bigrams(s: &str) -> Vec<(char, char)> {
    let chars: Vec<char> = s.chars().collect();
    chars.windows(2).map(|w| (w[0], w[1])).collect()
}

fn dice_similarity(a: &str, b: &str) -> f32 {
    if a == b {
        return 1.0;
    }
    if a.len() < 2 || b.len() < 2 {
        return if a.chars().any(|c| b.contains(c)) { 0.4 } else { 0.0 };
    }
    let ba = bigrams(a);
    let mut bb = bigrams(b);
    let mut matches = 0usize;
    for bg in &ba {
        if let Some(pos) = bb.iter().position(|x| x == bg) {
            matches += 1;
            bb.swap_remove(pos);
        }
    }
    (2.0 * matches as f32) / ((ba.len() + bigrams(b).len()) as f32)
}

fn text_similarity(query: &str, candidate: &str) -> f32 {
    if query.is_empty() || candidate.is_empty() {
        return 0.0;
    }
    if query == candidate {
        return 1.0;
    }
    let q_words: Vec<&str> = query.split_whitespace().collect();
    let c_words: Vec<&str> = candidate.split_whitespace().collect();
    let mut score: f32 = if candidate.starts_with(query) || query.starts_with(candidate) {
        0.86
    } else if candidate.contains(query) || query.contains(candidate) {
        0.78
    } else {
        0.0
    };
    let q_set: HashSet<&str> = q_words.iter().copied().collect();
    let c_set: HashSet<&str> = c_words.iter().copied().collect();
    let inter = q_set.intersection(&c_set).count();
    let union = q_set.union(&c_set).count();
    if union > 0 {
        let jaccard = inter as f32 / union as f32;
        if inter == q_set.len() && !q_set.is_empty() {
            score = score.max(0.75 + 0.17 * jaccard);
        } else if inter > 0 {
            score = score.max(0.42 + 0.42 * jaccard);
        }
    }
    score.max(dice_similarity(query, candidate) * 0.85)
}

fn best_text_score(q: &ParsedQuery, candidate_raw: &str) -> f32 {
    let c = normalize_text(candidate_raw);
    if c.is_empty() {
        return 0.0;
    }
    text_similarity(&q.full_norm, &c).max(text_similarity(&q.core_norm, &c))
}

fn rect_center_in_frame(rect: [i64; 4], frame: [u32; 2]) -> Option<[i64; 2]> {
    if rect[2] <= 0 || rect[3] <= 0 || frame[0] == 0 || frame[1] == 0 {
        return None;
    }
    let cx = rect[0].checked_add(rect[2] / 2)?;
    let cy = rect[1].checked_add(rect[3] / 2)?;
    if cx < 0 || cy < 0 || cx >= frame[0] as i64 || cy >= frame[1] as i64 {
        return None;
    }
    Some([cx, cy])
}

fn rects_overlap_or_contain(a: [i64; 4], b: [i64; 4], pad: i64) -> bool {
    if a[2] <= 0 || a[3] <= 0 || b[2] <= 0 || b[3] <= 0 {
        return false;
    }
    let ax1 = a[0].saturating_sub(pad);
    let ay1 = a[1].saturating_sub(pad);
    let ax2 = a[0].saturating_add(a[2]).saturating_add(pad);
    let ay2 = a[1].saturating_add(a[3]).saturating_add(pad);
    let bx1 = b[0];
    let by1 = b[1];
    let bx2 = b[0].saturating_add(b[2]);
    let by2 = b[1].saturating_add(b[3]);
    ax1 < bx2 && bx1 < ax2 && ay1 < by2 && by1 < ay2
}

fn center_inside_rect(center: [i64; 2], rect: [i64; 4], pad: i64) -> bool {
    if rect[2] <= 0 || rect[3] <= 0 {
        return false;
    }
    center[0] >= rect[0].saturating_sub(pad)
        && center[1] >= rect[1].saturating_sub(pad)
        && center[0] <= rect[0].saturating_add(rect[2]).saturating_add(pad)
        && center[1] <= rect[1].saturating_add(rect[3]).saturating_add(pad)
}

fn validate_state_basics(state: &ScreenState, expected_frame_seq: Option<u32>) -> Result<TargetBinding, GroundRejection> {
    let target = state.owner.ok_or(GroundRejection::UnsupportedScope)?;
    if state.frame[0] == 0
        || state.frame[1] == 0
        || !state.region.iter().all(|v| v.is_finite())
        || state.region[2] <= 0.0
        || state.region[3] <= 0.0
    {
        return Err(GroundRejection::InvalidScreenGeometry);
    }
    if let Some(expected) = expected_frame_seq
        && state.frame_seq != Some(expected)
    {
        return Err(GroundRejection::StaleFrame {
            expected,
            actual: state.frame_seq,
        });
    }
    Ok(target)
}

fn uia_display_label(el: &AxElement) -> String {
    for opt in [&el.title, &el.label, &el.placeholder, &el.id, &el.value] {
        if let Some(text) = opt
            && !text.trim().is_empty()
        {
            return text.trim().to_string();
        }
    }
    String::new()
}

fn overlapping_ocr_context(el: &AxElement, ocr: &[OcrObservation]) -> Option<String> {
    let el_rect = [el.x, el.y, el.w, el.h];
    let mut best: Option<&OcrObservation> = None;
    for obs in ocr {
        if center_inside_rect(obs.center_px, el_rect, 4) || rects_overlap_or_contain(el_rect, obs.rect_px, 0) {
            let replace = match best {
                None => true,
                Some(prev) => obs.text.chars().count() > prev.text.chars().count(),
            };
            if replace {
                best = Some(obs);
            }
        }
    }
    best.map(|o| o.text.clone())
}

fn score_uia_element(el: &AxElement, q: &ParsedQuery, ocr_context: Option<&str>) -> f32 {
    let primary_fields = [
        (el.title.as_deref(), 1.00f32),
        (el.label.as_deref(), 0.96),
        (el.placeholder.as_deref(), 0.92),
        (el.id.as_deref(), 0.88),
        (el.value.as_deref(), 0.72),
    ];
    let mut text_score = 0.0f32;
    for (field, weight) in primary_fields {
        if let Some(txt) = field {
            text_score = text_score.max(best_text_score(q, txt) * weight);
        }
    }
    if let Some(ctx) = ocr_context {
        // Supplementary OCR context helps locate unlabeled UIA controls without replacing UIA priority.
        text_score = text_score.max(best_text_score(q, ctx) * 0.90);
    }
    if text_score < 0.30 {
        return text_score;
    }
    if let Some(wanted) = &q.role_hint {
        if &el.role == wanted {
            text_score = (text_score + 0.08).min(1.0);
        } else if is_interactive_role(&el.role) {
            text_score *= 0.85;
        } else {
            text_score *= 0.70;
        }
    } else if is_interactive_role(&el.role) {
        text_score = (text_score + 0.03).min(1.0);
    } else {
        text_score *= 0.90;
    }
    if el.enabled == Some(false) {
        text_score *= 0.92;
    }
    text_score
}

fn score_ocr_observation(obs: &OcrObservation, q: &ParsedQuery) -> f32 {
    let mut s = best_text_score(q, &obs.text);
    if s < 0.30 {
        return s;
    }
    // Without UIA support, OCR visual targets sit just below equivalent exact UIA controls.
    s *= 0.94;
    if q.role_hint.is_some() {
        s *= 0.88;
    }
    s
}

fn ocr_covered_by_uia(obs: &OcrObservation, uia: &[GroundCandidate]) -> bool {
    uia.iter().any(|c| {
        (center_inside_rect(obs.center_px, c.rect_px, 4) || rects_overlap_or_contain(obs.rect_px, c.rect_px, 2))
            && best_text_score(
                &ParsedQuery {
                    full_norm: normalize_text(&obs.text),
                    core_norm: normalize_text(&obs.text),
                    role_hint: None,
                },
                &c.label,
            ) >= 0.75
    })
}

fn deduplicate_ocr_candidates(mut cands: Vec<GroundCandidate>) -> Vec<GroundCandidate> {
    cands.sort_by(|a, b| b.confidence.total_cmp(&a.confidence));
    let mut kept: Vec<GroundCandidate> = Vec::new();
    for cand in cands {
        let same_span = kept.iter().any(|k| {
            center_inside_rect(cand.center_px, k.rect_px, 2) || center_inside_rect(k.center_px, cand.rect_px, 2)
        });
        if !same_span {
            kept.push(cand);
        }
    }
    kept
}

fn format_clarification_prompt(query: &str, candidates: &[GroundCandidate]) -> String {
    let summary: Vec<String> = candidates
        .iter()
        .take(4)
        .map(|c| match c.uia_id {
            Some(n) => format!(
                "UIA #{n} {} {:?} at ({}, {}) [score {:.2}]",
                c.role, c.label, c.center_px[0], c.center_px[1], c.confidence
            ),
            None => format!(
                "OCR {} {:?} at ({}, {}) [score {:.2}]",
                c.role, c.label, c.center_px[0], c.center_px[1], c.confidence
            ),
        })
        .collect();
    format!(
        "Ambiguous target {query:?}; clarify between: {}",
        summary.join("; ")
    )
}

/// Resolve a natural-language target against `ScreenState` (stateless ownership checks only).
/// Prefer [`ground_verified`] when a live [`ProcessProbe`] and [`FrameGuard`] are available.
pub fn ground(state: &ScreenState, req: &GroundRequest) -> GroundOutcome {
    let target = match validate_state_basics(state, req.expected_frame_seq) {
        Ok(t) => t,
        Err(rej) => return GroundOutcome::Rejected(rej),
    };
    let Some(parsed) = parse_query(&req.query, req.preferred_role.as_deref()) else {
        return GroundOutcome::Rejected(GroundRejection::InvalidQuery);
    };
    let map = Mapping {
        region: state.region,
        frame: state.frame,
    };

    let mut uia_cands: Vec<(AxElement, GroundCandidate)> = Vec::new();
    for el in &state.uia_elements {
        let Some(n) = el.n else {
            continue;
        };
        let rect = [el.x, el.y, el.w, el.h];
        let Some(center_px) = rect_center_in_frame(rect, state.frame) else {
            continue;
        };
        let Ok(center_global) = map.to_global(center_px[0], center_px[1]) else {
            continue;
        };
        let ocr_context = overlapping_ocr_context(el, &state.ocr_observations);
        let confidence = score_uia_element(el, &parsed, ocr_context.as_deref());
        if confidence < MIN_GROUND_CONFIDENCE {
            continue;
        }
        let mut label = uia_display_label(el);
        if label.is_empty()
            && let Some(ctx) = &ocr_context
        {
            label = ctx.clone();
        }
        uia_cands.push((
            el.clone(),
            GroundCandidate {
                source: GroundSource::Uia,
                uia_id: Some(n),
                role: el.role.clone(),
                label,
                rect_px: rect,
                center_px,
                center_global,
                confidence,
                enabled: el.enabled != Some(false),
                interactive: is_interactive_role(&el.role),
                owner: target,
                ocr_context,
            },
        ));
    }

    uia_cands.sort_by(|a, b| {
        b.1.confidence
            .total_cmp(&a.1.confidence)
            .then_with(|| b.1.interactive.cmp(&a.1.interactive))
            .then_with(|| a.1.uia_id.cmp(&b.1.uia_id))
    });

    if !uia_cands.is_empty() {
        let first = &uia_cands[0];
        let ambiguous: Vec<GroundCandidate> = uia_cands
            .iter()
            .filter(|(_, c)| first.1.confidence - c.confidence <= AMBIGUITY_MARGIN)
            .map(|(_, c)| c.clone())
            .collect();
        if ambiguous.len() > 1 {
            return GroundOutcome::Ambiguous(AmbiguousMatch {
                query: req.query.clone(),
                reason: "multiple UIA elements match the description closely".into(),
                clarification_prompt: format_clarification_prompt(&req.query, &ambiguous),
                candidates: ambiguous,
            });
        }
        return GroundOutcome::Uia(UiaMatch {
            uia_id: first.1.uia_id.expect("uia candidate has #N"),
            element: first.0.clone(),
            center_px: first.1.center_px,
            center_global: first.1.center_global,
            confidence: first.1.confidence,
            enabled: first.1.enabled,
            owner: target,
            frame_seq: state.frame_seq,
            ocr_context: first.1.ocr_context.clone(),
        });
    }

    if !req.allow_ocr_fallback {
        return GroundOutcome::NoMatch {
            query: req.query.clone(),
        };
    }

    let uia_all: Vec<GroundCandidate> = state
        .uia_elements
        .iter()
        .filter_map(|el| {
            let n = el.n?;
            let rect = [el.x, el.y, el.w, el.h];
            let center_px = rect_center_in_frame(rect, state.frame)?;
            let center_global = map.to_global(center_px[0], center_px[1]).ok()?;
            Some(GroundCandidate {
                source: GroundSource::Uia,
                uia_id: Some(n),
                role: el.role.clone(),
                label: uia_display_label(el),
                rect_px: rect,
                center_px,
                center_global,
                confidence: 0.0,
                enabled: el.enabled != Some(false),
                interactive: is_interactive_role(&el.role),
                owner: target,
                ocr_context: None,
            })
        })
        .collect();

    let mut raw_ocr = Vec::new();
    for obs in &state.ocr_observations {
        if obs.owner != target || obs.source != "ocr" || obs.owner != state.owner.unwrap_or(target) {
            continue;
        }
        if ocr_covered_by_uia(obs, &uia_all) {
            continue;
        }
        let confidence = score_ocr_observation(obs, &parsed);
        if confidence < MIN_GROUND_CONFIDENCE {
            continue;
        }
        let Some(center_px) = rect_center_in_frame(obs.rect_px, state.frame) else {
            continue;
        };
        let Ok(center_global) = map.to_global(center_px[0], center_px[1]) else {
            continue;
        };
        raw_ocr.push(GroundCandidate {
            source: GroundSource::Ocr,
            uia_id: None,
            role: match obs.kind {
                crate::privacy::OcrSpanKind::Line => "ocr_line".into(),
                crate::privacy::OcrSpanKind::Word => "ocr_word".into(),
            },
            label: obs.text.clone(),
            rect_px: obs.rect_px,
            center_px,
            center_global,
            confidence,
            enabled: false,
            interactive: false,
            owner: target,
            ocr_context: Some(obs.text.clone()),
        });
    }

    let ocr_cands = deduplicate_ocr_candidates(raw_ocr);
    if ocr_cands.is_empty() {
        return GroundOutcome::NoMatch {
            query: req.query.clone(),
        };
    }

    let first = &ocr_cands[0];
    let ambiguous: Vec<GroundCandidate> = ocr_cands
        .iter()
        .filter(|c| first.confidence - c.confidence <= AMBIGUITY_MARGIN)
        .cloned()
        .collect();
    if ambiguous.len() > 1 {
        return GroundOutcome::Ambiguous(AmbiguousMatch {
            query: req.query.clone(),
            reason: "multiple visual OCR regions match the description closely".into(),
            clarification_prompt: format_clarification_prompt(&req.query, &ambiguous),
            candidates: ambiguous,
        });
    }

    GroundOutcome::VisualTarget(VisualTarget {
        label: first.label.clone(),
        role: first.role.clone(),
        rect_px: first.rect_px,
        center_px: first.center_px,
        center_global: first.center_global,
        confidence: first.confidence,
        owner: target,
        frame_seq: state.frame_seq,
        requires_confirmation: true,
    })
}

/// Resolve a natural-language target with live [`ProcessProbe`] and optional
/// [`FrameGuard`] verification so exited/reused processes fail closed.
pub fn ground_verified(
    state: &ScreenState,
    req: &GroundRequest,
    probe: &dyn ProcessProbe,
    guard: Option<&FrameGuard>,
) -> GroundOutcome {
    if let Some(g) = guard
        && let Some(why) = g.tripped()
    {
        return GroundOutcome::Rejected(GroundRejection::FrameGuardTripped(why.to_string()));
    }
    let target = match validate_state_basics(state, req.expected_frame_seq) {
        Ok(t) => t,
        Err(rej) => return GroundOutcome::Rejected(rej),
    };
    if probe.start_time(target.pid) != Some(target.start_time) {
        return GroundOutcome::Rejected(GroundRejection::TargetExitedOrReused);
    }
    ground(state, req)
}

/// Validate an explicit UIA `#N` reference strictly against `state` and an optional cached `AxElement`.
/// OCR observations are never indexed or returned here.
pub fn validate_uia_reference<'a>(
    state: &'a ScreenState,
    expected_frame_seq: u32,
    n: u32,
    expected: Option<&AxElement>,
    probe: &dyn ProcessProbe,
) -> Result<&'a AxElement, GroundRejection> {
    if n == 0 || n > 100_000 {
        return Err(GroundRejection::InvalidUiaId(n));
    }
    let target = validate_state_basics(state, Some(expected_frame_seq))?;
    if probe.start_time(target.pid) != Some(target.start_time) {
        return Err(GroundRejection::TargetExitedOrReused);
    }
    let current = state
        .action_element(n)
        .ok_or_else(|| GroundRejection::StaleElement(format!("UIA #{n} not found in current ScreenState")))?;
    if let Some(prev) = expected {
        let same_identity = current.role == prev.role
            && (
                current.title.as_ref(),
                current.label.as_ref(),
                current.placeholder.as_ref(),
                current.id.as_ref(),
            ) == (
                prev.title.as_ref(),
                prev.label.as_ref(),
                prev.placeholder.as_ref(),
                prev.id.as_ref(),
            );
        let same_rect = (current.x - prev.x).abs() <= 1
            && (current.y - prev.y).abs() <= 1
            && (current.w - prev.w).abs() <= 1
            && (current.h - prev.h).abs() <= 1;
        if !same_identity || !same_rect {
            return Err(GroundRejection::StaleElement(format!(
                "UIA #{n} changed role, text, or bounding rect since table capture"
            )));
        }
    }
    Ok(current)
}

fn point_in_window_rect(x: f64, y: f64, rect: [f64; 4]) -> bool {
    rect[2] > 0.0 && rect[3] > 0.0 && x >= rect[0] && y >= rect[1] && x < rect[0] + rect[2] && y < rect[1] + rect[3]
}

fn target_window_covers(windows: &[WindowInfo], target: TargetBinding, gx: f64, gy: f64, mode: Mode) -> bool {
    match mode {
        Mode::Drive => windows
            .iter()
            .find(|w| w.on_screen && point_in_window_rect(gx, gy, w.rect))
            .is_some_and(|top| top.owner == target),
        Mode::Background => windows
            .iter()
            .any(|w| w.owner == target && w.on_screen && point_in_window_rect(gx, gy, w.rect)),
        Mode::DryRun | Mode::Guide => false,
    }
}

/// Convert a coordinate-grounded [`VisualTarget`] into a [`VerifiedCoordinateClick`]
/// only after validating:
/// 1. `ScreenState` is still Private, same `owner` and `frame_seq`, and `FrameGuard` is clear;
/// 2. `target` process is still alive with the same `start_time`;
/// 3. `center_px` and `rect_px` remain inside `state.frame`, and `center_global` lies inside `state.region`;
/// 4. An on-screen window owned by `target` covers `center_global` (and is topmost in Drive mode);
/// 5. Safety mode gate passes AND explicit user/session confirmation is satisfied when required.
pub fn authorize_coordinate_action(
    state: &ScreenState,
    visual: &VisualTarget,
    auth: CoordinateAuth,
    windows: &[WindowInfo],
    probe: &dyn ProcessProbe,
    guard: Option<&FrameGuard>,
) -> Result<VerifiedCoordinateClick, String> {
    if let Some(g) = guard
        && let Some(why) = g.tripped()
    {
        return Err(format!("coordinate_refused: frame guard tripped: {why}"));
    }
    let target = state
        .owner
        .ok_or_else(|| "coordinate_refused: Private target required".to_string())?;
    if visual.owner != target {
        return Err("coordinate_refused: visual target owner mismatch".into());
    }
    if probe.start_time(target.pid) != Some(target.start_time) {
        return Err("coordinate_refused: target exited or pid reused".into());
    }
    let frame_seq = state
        .frame_seq
        .filter(|seq| visual.frame_seq == Some(*seq))
        .ok_or_else(|| "coordinate_refused: stale frame for visual target".to_string())?;

    if !rect_center_in_frame(visual.rect_px, state.frame).is_some_and(|c| c == visual.center_px) {
        return Err("coordinate_refused: target center outside frame or rect".into());
    }
    let map = Mapping {
        region: state.region,
        frame: state.frame,
    };
    let (gx, gy) = map.to_global(visual.center_px[0], visual.center_px[1])?;
    if !point_in_window_rect(gx, gy, state.region) {
        return Err("coordinate_refused: mapped coordinates outside captured region".into());
    }

    safety::check_mode(auth.session_mode, Some(auth.action_mode), auth.drive_consent, true)?;
    if auth.action_mode.posts_nothing() {
        return Err("coordinate_refused: mode does not authorize pointer input".into());
    }
    if !target_window_covers(windows, target, gx, gy, auth.action_mode) {
        return Err("coordinate_refused: off_target_window at coordinate".into());
    }
    let needs_confirm = visual.requires_confirmation || auth.require_confirmation;
    if needs_confirm && (auth.confirm_policy != ConfirmPolicy::Approve || !auth.confirmed_by_user) {
        return Err("confirmation_required: OCR-only coordinate action requires confirmation".into());
    }

    Ok(VerifiedCoordinateClick {
        frame_seq,
        center_px: visual.center_px,
        center_global: (gx, gy),
        owner: target,
        line: Line::Click {
            x: visual.center_px[0],
            y: visual.center_px[1],
            button: crate::lines::Button::Left,
            count: 1,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::{AxNode, OcrSpanKind};

    const APP: TargetBinding = TargetBinding {
        pid: 42,
        start_time: 1000,
    };
    const OTHER: TargetBinding = TargetBinding { pid: 7, start_time: 5 };

    struct FixedProbe(Option<u64>);
    impl ProcessProbe for FixedProbe {
        fn start_time(&self, _pid: u32) -> Option<u64> {
            self.0
        }
    }

    fn ax(role: &str, title: &str, rect: [i64; 4]) -> AxNode {
        AxNode {
            role: role.into(),
            title: Some(title.into()),
            enabled: true,
            owner: Some(APP),
            rect,
            ..Default::default()
        }
    }

    fn ocr_line(text: &str, rect: [i64; 4], owner: TargetBinding) -> OcrObservation {
        OcrObservation {
            text: text.into(),
            rect_px: rect,
            center_px: [rect[0] + rect[2] / 2, rect[1] + rect[3] / 2],
            rect_norm1000: [
                (rect[0] * 1000 / 800).clamp(0, 1000),
                (rect[1] * 1000 / 600).clamp(0, 1000),
                (rect[2] * 1000 / 800).clamp(0, 1000),
                (rect[3] * 1000 / 600).clamp(0, 1000),
            ],
            confidence: None,
            source: "ocr".into(),
            kind: OcrSpanKind::Line,
            owner,
        }
    }

    #[test]
    fn identifies_buttons_fields_links_and_menus_with_uia_priority() {
        let mut root = ax("group", "Window", [0, 0, 800, 600]);
        root.children = vec![
            ax("field", "Username", [20, 20, 200, 28]),
            ax("button", "Sign in", [20, 60, 100, 30]),
            ax("link", "Forgot password", [20, 100, 140, 20]),
            ax("menuitem", "Preferences", [20, 130, 120, 24]),
            ax("text", "Sign in", [20, 180, 90, 20]),
        ];
        // Duplicate OCR span for "Sign in" and supplementary OCR context inside an unlabeled button.
        let mut icon_btn = ax("button", "", [200, 60, 80, 30]);
        icon_btn.id = Some("btn_export".into());
        root.children.push(icon_btn);

        let ocr = vec![
            ocr_line("Sign in", [25, 65, 90, 20], APP),
            ocr_line("Export", [210, 65, 60, 20], APP),
        ];
        let state = ScreenState::private(Some(7), 1, APP, [100.0, 50.0, 800.0, 600.0], [800, 600], &[root], ocr)
            .expect("private screen state");

        match ground_verified(&state, &GroundRequest::new("Username field"), &FixedProbe(Some(1000)), None) {
            GroundOutcome::Uia(m) => {
                assert_eq!(m.element.role, "field");
                assert_eq!(m.uia_id, m.element.n.unwrap());
                assert!(m.confidence >= 0.85);
            }
            other => panic!("expected UIA field match, got {other:?}"),
        }
        match ground(&state, &GroundRequest::new("click Sign in button")) {
            GroundOutcome::Uia(m) => {
                assert_eq!(m.element.role, "button");
                assert_eq!(m.element.title.as_deref(), Some("Sign in"));
                assert_eq!(m.ocr_context.as_deref(), Some("Sign in"));
            }
            other => panic!("expected UIA button match over passive text/OCR, got {other:?}"),
        }
        match ground(&state, &GroundRequest::new("Forgot password link")) {
            GroundOutcome::Uia(m) => assert_eq!(m.element.role, "link"),
            other => panic!("expected UIA link match, got {other:?}"),
        }
        match ground(&state, &GroundRequest::new("Preferences menu")) {
            GroundOutcome::Uia(m) => assert_eq!(m.element.role, "menuitem"),
            other => panic!("expected UIA menuitem match, got {other:?}"),
        }
        match ground(&state, &GroundRequest::new("Export")) {
            GroundOutcome::Uia(m) => {
                assert_eq!(m.element.role, "button");
                assert_eq!(m.ocr_context.as_deref(), Some("Export"));
            }
            other => panic!("expected UIA button enriched with OCR context, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_and_ambiguous_matches_request_clarification() {
        let mut root = ax("group", "Window", [0, 0, 800, 600]);
        root.children = vec![
            ax("button", "Delete", [20, 40, 80, 30]),
            ax("button", "Delete", [20, 120, 80, 30]),
        ];
        let state = ScreenState::private(Some(1), 1, APP, [0.0, 0.0, 800.0, 600.0], [800, 600], &[root], vec![])
            .unwrap();
        match ground(&state, &GroundRequest::new("Delete button")) {
            GroundOutcome::Ambiguous(amb) => {
                assert_eq!(amb.candidates.len(), 2);
                assert_eq!(amb.candidates[0].uia_id, Some(1));
                assert_eq!(amb.candidates[1].uia_id, Some(2));
                assert!(amb.clarification_prompt.contains("UIA #1"));
                assert!(amb.clarification_prompt.contains("UIA #2"));
            }
            other => panic!("expected Ambiguous outcome, got {other:?}"),
        }

        // Duplicate OCR-only regions also trigger clarification.
        let dup_ocr = ScreenState::private(
            Some(2),
            1,
            APP,
            [0.0, 0.0, 800.0, 600.0],
            [800, 600],
            &[],
            vec![ocr_line("Retry", [40, 40, 60, 20], APP), ocr_line("Retry", [40, 200, 60, 20], APP)],
        )
        .unwrap();
        match ground(&dup_ocr, &GroundRequest::new("Retry")) {
            GroundOutcome::Ambiguous(amb) => {
                assert_eq!(amb.candidates.len(), 2);
                assert!(amb.candidates.iter().all(|c| c.uia_id.is_none()));
            }
            other => panic!("expected Ambiguous OCR outcome, got {other:?}"),
        }
    }

    #[test]
    fn ocr_only_visual_target_computes_physical_center_and_blocks_auto_click() {
        let obs = vec![
            ocr_line("Export PDF", [300, 200, 120, 40], APP),
            OcrObservation {
                text: "Export".into(),
                rect_px: [300, 200, 60, 40],
                center_px: [330, 220],
                rect_norm1000: [375, 333, 75, 66],
                confidence: None,
                source: "ocr".into(),
                kind: OcrSpanKind::Word,
                owner: APP,
            },
        ];
        // Frame 800x600 covering global region [100, 50, 1600, 1200] (2x scale).
        let state = ScreenState::private(Some(3), 1, APP, [100.0, 50.0, 1600.0, 1200.0], [800, 600], &[], obs)
            .unwrap();
        let visual = match ground(&state, &GroundRequest::new("Export PDF")) {
            GroundOutcome::VisualTarget(v) => v,
            other => panic!("expected VisualTarget, got {other:?}"),
        };
        assert_eq!(visual.center_px, [360, 220]);
        // (360 + 0.5) * 2.0 + 100.0 = 821.0, (220 + 0.5) * 2.0 + 50.0 = 491.0
        assert_eq!(visual.center_global, (821.0, 491.0));
        assert!(visual.requires_confirmation);
        assert!(state.action_element(1).is_none());

        let own_win = [WindowInfo {
            owner: APP,
            rect: [100.0, 50.0, 1600.0, 1200.0],
            on_screen: true,
        }];
        let probe = FixedProbe(Some(1000));

        // 1. Default ConfirmPolicy::Deny refuses automatic click from OCR target.
        let unconfirmed = CoordinateAuth {
            session_mode: Mode::Background,
            action_mode: Mode::Background,
            drive_consent: false,
            confirm_policy: ConfirmPolicy::Deny,
            confirmed_by_user: false,
            require_confirmation: true,
        };
        assert!(
            authorize_coordinate_action(&state, &visual, unconfirmed, &own_win, &probe, None)
                .unwrap_err()
                .contains("confirmation_required")
        );

        // 2. Drive mode covered by foreign window refuses off_target_window even if confirmed.
        let covered = [
            WindowInfo {
                owner: OTHER,
                rect: [700.0, 400.0, 300.0, 300.0],
                on_screen: true,
            },
            own_win[0].clone(),
        ];
        let confirmed_drive = CoordinateAuth {
            session_mode: Mode::Drive,
            action_mode: Mode::Drive,
            drive_consent: true,
            confirm_policy: ConfirmPolicy::Approve,
            confirmed_by_user: true,
            require_confirmation: true,
        };
        assert!(
            authorize_coordinate_action(&state, &visual, confirmed_drive, &covered, &probe, None)
                .unwrap_err()
                .contains("off_target_window")
        );

        // 3. Verified target window + explicit confirmation returns safe planned click.
        let confirmed_bg = CoordinateAuth {
            confirm_policy: ConfirmPolicy::Approve,
            confirmed_by_user: true,
            ..unconfirmed
        };
        let verified = authorize_coordinate_action(&state, &visual, confirmed_bg, &own_win, &probe, None).unwrap();
        assert_eq!(verified.center_px, [360, 220]);
        assert_eq!(
            verified.line,
            Line::Click {
                x: 360,
                y: 220,
                button: crate::lines::Button::Left,
                count: 1
            }
        );
    }

    #[test]
    fn rejects_stale_invalid_and_off_target_references() {
        let mut root = ax("group", "Window", [0, 0, 800, 600]);
        root.children = vec![ax("button", "Save", [20, 40, 80, 30])];
        let state = ScreenState::private(Some(10), 1, APP, [0.0, 0.0, 800.0, 600.0], [800, 600], &[root], vec![])
            .unwrap();
        let probe = FixedProbe(Some(1000));

        // Stale frame seq rejected fail-closed.
        let mut stale_req = GroundRequest::new("Save");
        stale_req.expected_frame_seq = Some(9);
        assert_eq!(
            ground_verified(&state, &stale_req, &probe, None),
            GroundOutcome::Rejected(GroundRejection::StaleFrame {
                expected: 9,
                actual: Some(10)
            })
        );

        // PID reuse rejected fail-closed.
        assert_eq!(
            ground_verified(&state, &GroundRequest::new("Save"), &FixedProbe(Some(2000)), None),
            GroundOutcome::Rejected(GroundRejection::TargetExitedOrReused)
        );

        // Invalid and mutated UIA element references rejected fail-closed.
        assert_eq!(
            validate_uia_reference(&state, 10, 0, None, &probe),
            Err(GroundRejection::InvalidUiaId(0))
        );
        let mut shifted = state.action_element(1).unwrap().clone();
        shifted.x += 25;
        assert!(matches!(
            validate_uia_reference(&state, 10, 1, Some(&shifted), &probe),
            Err(GroundRejection::StaleElement(_))
        ));
        assert!(matches!(
            validate_uia_reference(&state, 10, 2, None, &probe),
            Err(GroundRejection::StaleElement(_))
        ));

        // FullScreen rejects grounding fail-closed.
        let fs = ScreenState::fullscreen(Some(11), 1, [0.0, 0.0, 800.0, 600.0], [800, 600]);
        assert_eq!(
            ground(&fs, &GroundRequest::new("Save")),
            GroundOutcome::Rejected(GroundRejection::UnsupportedScope)
        );
    }
}
