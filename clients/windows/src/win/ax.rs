//! UI Automation on the bound target only: ElementFromHandleBuildCache on each
//! of the target's top-level windows with one cache request (control view,
//! subtree), then `uia::to_ax`. Field values are read afterwards for plain
//! text fields only; a password field, and anything under one, is never read.
//!
//! A Store app is read from its CoreWindow (winlist::owner), never from the
//! frame host that draws every Store app.
//!
//! Acting never touches the pointer: InvokePattern, TogglePattern,
//! SelectionItemPattern, ExpandCollapsePattern, ValuePattern.SetValue and
//! SetFocus on the element the session picked from the table, and as the last
//! press choice LegacyIAccessible DoDefaultAction (classic Win32 controls with
//! none of those patterns). One action is chosen in `uia::plan_act`; never a
//! password field.

use std::time::{Duration, Instant};

use freefall_client_core::backend::{Accessibility, AxAction};
use freefall_client_core::privacy::{AxNode, TargetBinding};
use freefall_client_core::protocol::AxElement;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomation2, IUIAutomationCacheRequest, IUIAutomationElement,
    IUIAutomationExpandCollapsePattern, IUIAutomationInvokePattern, IUIAutomationLegacyIAccessiblePattern,
    IUIAutomationSelectionItemPattern, IUIAutomationTogglePattern, IUIAutomationValuePattern, TreeScope_Subtree,
    UIA_AutomationIdPropertyId, UIA_BoundingRectanglePropertyId, UIA_ControlTypePropertyId,
    UIA_ExpandCollapsePatternId, UIA_HelpTextPropertyId, UIA_InvokePatternId, UIA_IsEnabledPropertyId,
    UIA_IsPasswordPropertyId, UIA_LegacyIAccessiblePatternId, UIA_NamePropertyId, UIA_PROPERTY_ID,
    UIA_ProcessIdPropertyId, UIA_SelectionItemPatternId, UIA_TogglePatternId, UIA_ValuePatternId,
};
use windows::core::{BSTR, Interface};

use super::probe;
use crate::uia::{self, Patterns, UiaAct, UiaElement, property};
use crate::winlist;

// The pure module's ids are the SDK's: checked when this compiles for Windows.
const _: () = {
    assert!(UIA_BoundingRectanglePropertyId.0 == property::BOUNDING_RECTANGLE);
    assert!(UIA_ProcessIdPropertyId.0 == property::PROCESS_ID);
    assert!(UIA_ControlTypePropertyId.0 == property::CONTROL_TYPE);
    assert!(UIA_NamePropertyId.0 == property::NAME);
    assert!(UIA_IsEnabledPropertyId.0 == property::IS_ENABLED);
    assert!(UIA_AutomationIdPropertyId.0 == property::AUTOMATION_ID);
    assert!(UIA_HelpTextPropertyId.0 == property::HELP_TEXT);
    assert!(UIA_IsPasswordPropertyId.0 == property::IS_PASSWORD);
};

/// Bounds of one read, so a huge app cannot stall the session.
const MAX_NODES: usize = 3000;
const MAX_DEPTH: usize = 40;
const TREE_TIMEOUT: Duration = Duration::from_secs(4);
const COM_TIMEOUT_MS: u32 = 2000;

fn err(what: &'static str) -> impl Fn(windows::core::Error) -> String {
    move |e| format!("uia: {what}: {e}")
}

pub struct WinAx {
    uia: IUIAutomation,
    cache: IUIAutomationCacheRequest,
    /// Live elements of the last read, indexed by `UiaElement::handle`.
    store: Vec<IUIAutomationElement>,
    last: Vec<UiaElement>,
}

impl WinAx {
    pub fn new() -> Result<WinAx, String> {
        // SAFETY: COM is initialized (MTA) by win::init.
        unsafe {
            let uia: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).map_err(err("CUIAutomation"))?;
            if let Ok(uia2) = uia.cast::<IUIAutomation2>() {
                let _ = uia2.SetTransactionTimeout(COM_TIMEOUT_MS);
                let _ = uia2.SetConnectionTimeout(COM_TIMEOUT_MS);
            }
            let cache = uia.CreateCacheRequest().map_err(err("cache request"))?;
            for id in property::CACHED {
                cache.AddProperty(UIA_PROPERTY_ID(id)).map_err(err("cache property"))?;
            }
            cache.SetTreeScope(TreeScope_Subtree).map_err(err("tree scope"))?;
            cache
                .SetTreeFilter(&uia.ControlViewCondition().map_err(err("control view"))?)
                .map_err(err("tree filter"))?;
            Ok(WinAx {
                uia,
                cache,
                store: Vec::new(),
                last: Vec::new(),
            })
        }
    }

    /// Strict password-rectangle discovery for Stage 5.1b OCR sanitization.
    /// Fails closed if the target exited, has no visible windows, hits depth/node
    /// limits, or any window/element read is incomplete, rather than treating
    /// incomplete discovery as empty password protection.
    #[allow(clippy::too_many_arguments)]
    fn collect_password_rects_strict(
        &self,
        e: &IUIAutomationElement,
        under_password: bool,
        depth: usize,
        count: &mut usize,
        region: [f64; 4],
        frame: [u32; 2],
        deadline: Instant,
        out: &mut Vec<[i64; 4]>,
    ) -> Result<(), String> {
        if Instant::now() >= deadline {
            return Err("uia: password discovery timed out".into());
        }
        *count += 1;
        if *count > MAX_NODES {
            return Err("uia: password discovery exceeded node limit".into());
        }
        // SAFETY: cached property reads on this UIA element.
        unsafe {
            let is_password = e.CachedIsPassword().map(|b| b.as_bool()).unwrap_or(true);
            let secret = under_password || is_password;
            if secret {
                let r = e.CachedBoundingRectangle().map_err(err("password bounding rect"))?;
                let screen = [
                    r.left as f64,
                    r.top as f64,
                    (r.right as f64 - r.left as f64).max(0.0),
                    (r.bottom as f64 - r.top as f64).max(0.0),
                ];
                let mapped = uia::frame_rect(screen, region, frame);
                if mapped[2] > 0 && mapped[3] > 0 {
                    out.push(mapped);
                }
            }
            if let Ok(children) = e.GetCachedChildren() {
                let n = children.Length().map_err(err("password children length"))?;
                if n > 0 && depth >= MAX_DEPTH {
                    return Err("uia: password discovery exceeded depth limit".into());
                }
                for i in 0..n {
                    let c = children.GetElement(i).map_err(err("password child element"))?;
                    self.collect_password_rects_strict(&c, secret, depth + 1, count, region, frame, deadline, out)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn password_rects_strict(
        &self,
        target: TargetBinding,
        region: [f64; 4],
        frame: [u32; 2],
    ) -> Result<Vec<[i64; 4]>, String> {
        if frame[0] == 0 || frame[1] == 0 || region[2] <= 0.0 || region[3] <= 0.0 {
            return Err("uia: invalid frame or region for password discovery".into());
        }
        if probe::start_time(target.pid) != Some(target.start_time) {
            return Err("uia: the target app exited".into());
        }
        let windows = probe::windows();
        let order = winlist::paint_order(&windows, target);
        if order.is_empty() {
            return Err("uia: no visible target window for password discovery".into());
        }
        let deadline = Instant::now() + TREE_TIMEOUT;
        let mut count = 0usize;
        let mut rects = Vec::new();
        for (hwnd, _) in order.into_iter().rev() {
            let (pid, root_hwnd) = probe::owner_of(probe::hwnd(hwnd));
            if pid != target.pid {
                return Err("uia: target window changed owner during password discovery".into());
            }
            // SAFETY: target-owned HWND verified immediately above.
            let root = unsafe { self.uia.ElementFromHandleBuildCache(probe::hwnd(root_hwnd), &self.cache) }
                .map_err(err("incomplete window UIA cache"))?;
            self.collect_password_rects_strict(&root, false, 0, &mut count, region, frame, deadline, &mut rects)?;
        }
        if probe::start_time(target.pid) != Some(target.start_time) {
            return Err("uia: the target app exited during password discovery".into());
        }
        Ok(rects)
    }

    /// One cached element to the pure struct; its value read only when allowed.
    fn read(
        &mut self,
        e: &IUIAutomationElement,
        under_password: bool,
        depth: usize,
        deadline: Instant,
    ) -> Result<UiaElement, String> {
        if Instant::now() >= deadline {
            return Err("uia: tree read timed out".into());
        }
        // SAFETY: cached reads on an element from this thread's UIA client.
        unsafe {
            let control_type = e.CachedControlType().map(|c| c.0).unwrap_or(0); // unknown: "group", never listed as a control
            let is_password = e.CachedIsPassword().map(|b| b.as_bool()).unwrap_or(true); // unknown: treat as secret
            let r = e.CachedBoundingRectangle().unwrap_or_default();
            let mut out = UiaElement {
                handle: self.store.len(),
                control_type,
                name: e.CachedName().map(|s| s.to_string()).unwrap_or_default(),
                automation_id: e.CachedAutomationId().map(|s| s.to_string()).unwrap_or_default(),
                help_text: e.CachedHelpText().map(|s| s.to_string()).unwrap_or_default(),
                is_enabled: e.CachedIsEnabled().map(|b| b.as_bool()).unwrap_or(false),
                is_password,
                process_id: e.CachedProcessId().unwrap_or(0) as u32,
                // Screen rect for now; mapped to frame pixels by `tree`.
                rect: [
                    r.left as i64,
                    r.top as i64,
                    (r.right as i64 - r.left as i64).max(0),
                    (r.bottom as i64 - r.top as i64).max(0),
                ],
                ..Default::default()
            };
            self.store.push(e.clone());
            if uia::reads_value(control_type, is_password, under_password)
                && let Ok(p) = e.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                && let Ok(v) = p.CurrentValue()
            {
                out.value = Some(uia::clip_value(&v.to_string()));
            }
            if depth < MAX_DEPTH
                && self.store.len() < MAX_NODES
                && let Ok(children) = e.GetCachedChildren()
            {
                let n = children.Length().unwrap_or(0);
                for i in 0..n {
                    if self.store.len() >= MAX_NODES || Instant::now() >= deadline {
                        break;
                    }
                    if let Ok(c) = children.GetElement(i) {
                        let child = self.read(&c, under_password || is_password, depth + 1, deadline)?;
                        out.children.push(child);
                    }
                }
            }
            Ok(out)
        }
    }

    fn patterns(e: &IUIAutomationElement) -> Patterns {
        // SAFETY: pattern queries on a live element; failures mean "not supported".
        unsafe {
            Patterns {
                invoke: e
                    .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                    .is_ok(),
                toggle: e
                    .GetCurrentPatternAs::<IUIAutomationTogglePattern>(UIA_TogglePatternId)
                    .is_ok(),
                selection_item: e
                    .GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
                    .is_ok(),
                expand_collapse: e
                    .GetCurrentPatternAs::<IUIAutomationExpandCollapsePattern>(UIA_ExpandCollapsePatternId)
                    .is_ok(),
                value: e
                    .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                    .is_ok(),
                default_action: e
                    .GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(UIA_LegacyIAccessiblePatternId)
                    .and_then(|p| p.CurrentDefaultAction())
                    .is_ok_and(|a| !a.is_empty()),
            }
        }
    }
}

fn map_rects(e: &mut UiaElement, region: [f64; 4], frame: [u32; 2]) {
    let r = e.rect;
    e.rect = uia::frame_rect([r[0] as f64, r[1] as f64, r[2] as f64, r[3] as f64], region, frame);
    for c in &mut e.children {
        map_rects(c, region, frame);
    }
}

impl Accessibility for WinAx {
    fn tree(&mut self, target: TargetBinding, region: [f64; 4], frame: [u32; 2]) -> Result<Vec<AxNode>, String> {
        self.store.clear();
        self.last.clear();
        if probe::start_time(target.pid) != Some(target.start_time) {
            return Err("uia: the target app exited".into());
        }
        // Only the target's own top-level windows: no other process is read.
        let windows = probe::windows();
        for (hwnd, _) in winlist::paint_order(&windows, target).into_iter().rev() {
            // A Store app is read from its CoreWindow: the frame around it
            // belongs to the frame host, and to_ax drops other processes' nodes.
            let (pid, root) = probe::owner_of(probe::hwnd(hwnd));
            if pid != target.pid {
                continue; // changed owner between the list and the read
            }
            // SAFETY: a window of the target, checked just above.
            let root = match unsafe { self.uia.ElementFromHandleBuildCache(probe::hwnd(root), &self.cache) } {
                Ok(r) => r,
                Err(_) => continue, // closed between the list and the read
            };
            let mut e = self.read(&root, false, 0, Instant::now() + TREE_TIMEOUT)?;
            map_rects(&mut e, region, frame);
            self.last.push(e);
        }
        let start = probe::memo_start_time();
        Ok(self.last.iter().map(|e| uia::to_ax(e, &start)).collect())
    }

    fn act(&mut self, target: TargetBinding, element: &AxElement, action: &AxAction) -> Result<&'static str, String> {
        let start = probe::memo_start_time();
        let found = uia::locate(&self.last, element, &start, target)
            .ok_or("stale_target")?
            .clone();
        let live = self.store.get(found.handle).ok_or("stale_target")?.clone();
        // Re-verify live element identity, password status, and enabled state before acting.
        unsafe {
            let live_pid = live.CurrentProcessId().map_err(|_| "stale_target")? as u32;
            if live_pid != target.pid || probe::start_time(target.pid) != Some(target.start_time) {
                return Err("stale_target".into());
            }
            if live.CurrentIsPassword().map(|b| b.as_bool()).unwrap_or(true) {
                return Err("bad_command: cannot act on a password field".into());
            }
            if !matches!(action, AxAction::Focus) {
                if !live.CurrentIsEnabled().map(|b| b.as_bool()).unwrap_or(false) {
                    return Err("element_disabled".into());
                }
                if live.CurrentIsOffscreen().map(|b| b.as_bool()).unwrap_or(false) {
                    return Err("stale_target".into());
                }
            }
        }
        let mut e = found;
        e.patterns = Self::patterns(&live);
        // The current text, to append to (never read for a password field:
        // plan_act refuses those before anything is read or written).
        let current = if matches!(action, AxAction::Insert(_)) && !e.is_password {
            // SAFETY: ValuePattern on a live, non-password element of the target.
            unsafe {
                let p = live
                    .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                    .ok();
                if let Some(p) = &p
                    && p.CurrentIsReadOnly().map(|b| b.as_bool()).unwrap_or(true)
                {
                    return Err("bad_command: the field is read-only".into());
                }
                p.and_then(|p| p.CurrentValue().ok()).map(|v| v.to_string())
            }
        } else {
            None
        };
        let act = uia::plan_act(&e, action, current.as_deref())?;
        // SAFETY: pattern calls on a live element of the bound target.
        unsafe {
            match &act {
                UiaAct::Invoke => live
                    .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                    .and_then(|p| p.Invoke()),
                UiaAct::Toggle => live
                    .GetCurrentPatternAs::<IUIAutomationTogglePattern>(UIA_TogglePatternId)
                    .and_then(|p| p.Toggle()),
                UiaAct::Select => live
                    .GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
                    .and_then(|p| p.Select()),
                UiaAct::Expand => live
                    .GetCurrentPatternAs::<IUIAutomationExpandCollapsePattern>(UIA_ExpandCollapsePatternId)
                    .and_then(|p| p.Expand()),
                UiaAct::DefaultAction => live
                    .GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(UIA_LegacyIAccessiblePatternId)
                    .and_then(|p| p.DoDefaultAction()),
                UiaAct::Focus => live.SetFocus(),
                UiaAct::SetValue(v) => live
                    .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                    .and_then(|p| p.SetValue(&BSTR::from(v.as_str()))),
            }
        }
        .map_err(err("act"))?;
        Ok(act.via())
    }

    fn password_rects_strict(
        &self,
        target: TargetBinding,
        region: [f64; 4],
        frame: [u32; 2],
    ) -> Result<Vec<[i64; 4]>, String> {
        WinAx::password_rects_strict(self, target, region, frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exited_target_and_empty_table_fail_closed() {
        crate::win::init().ok();
        let mut ax = WinAx::new().expect("UIAutomation COM init");
        let missing = TargetBinding {
            pid: u32::MAX - 1,
            start_time: 12345,
        };
        let err = ax.tree(missing, [0.0, 0.0, 800.0, 600.0], [800, 600]).unwrap_err();
        assert!(err.contains("exited"), "{err}");

        let el = AxElement {
            n: Some(1),
            role: "button".into(),
            title: Some("OK".into()),
            label: None,
            placeholder: None,
            id: None,
            value: None,
            enabled: Some(true),
            x: 10,
            y: 10,
            w: 40,
            h: 20,
        };
        assert_eq!(ax.act(missing, &el, &AxAction::Press).unwrap_err(), "stale_target");
        assert!(
            ax.password_rects_strict(missing, [0.0, 0.0, 800.0, 600.0], [800, 600])
                .is_err(),
            "password discovery must fail closed for exited target"
        );
        let live_self = TargetBinding {
            pid: std::process::id(),
            start_time: probe::start_time(std::process::id()).unwrap(),
        };
        assert!(
            ax.password_rects_strict(live_self, [0.0, 0.0, 800.0, 600.0], [0, 600])
                .is_err(),
            "invalid frame must fail closed"
        );
    }
}
