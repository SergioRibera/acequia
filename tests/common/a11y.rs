//! The accessibility tree as assistive technology gets it: each element's
//! role, name and states, computed the way Freya builds AccessKit nodes
//! (a node is named after its own value or its first child's text,
//! otherwise after its `a11y_alt`), with hidden subtrees left out.

use freya::prelude::*;
use freya_core::integration::ElementExt;
use freya_testing::TestingNode;

use super::Harness;

/// One node of the tree.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent states of one accessibility node"
)]
#[derive(Clone, Debug)]
pub struct A11yNode {
    pub id: Option<AccessibilityId>,
    pub role: accesskit::Role,
    pub name: String,
    pub focusable: bool,
    pub disabled: bool,
    pub toggled: Option<accesskit::Toggled>,
    pub selected: Option<bool>,
    pub expanded: Option<bool>,
    pub busy: bool,
    pub live: Option<accesskit::Live>,
    /// Logical pixels: x, y, width, height.
    pub area: (f32, f32, f32, f32),
    /// On screen (not scrolled away).
    pub visible: bool,
}

impl A11yNode {
    /// Whether the node does something when pressed.
    #[must_use]
    pub fn clickable(&self) -> bool {
        self.focusable && !self.disabled
    }
}

fn finished(element: &dyn ElementExt) -> (Option<AccessibilityId>, Focusable, accesskit::Node) {
    let data = element.accessibility();
    let mut builder = data.builder.clone();
    element.finish_accessibility(&mut builder);
    (data.a11y_id, data.a11y_focusable.clone(), builder)
}

/// Whether the node is on screen. `freya-testing` panics for nodes without
/// effect state, which Freya itself treats as visible, so does this.
fn visible(node: &TestingNode) -> bool {
    static QUIET: std::sync::Once = std::sync::Once::new();
    QUIET.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let from_visibility = info
                .location()
                .is_some_and(|l| l.file().contains("freya-testing") && l.line() == 716);
            if !from_visibility {
                default(info);
            }
        }));
    });
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| node.is_visible())).unwrap_or(true)
}

fn collect(node: &TestingNode, scale: f32, out: &mut Vec<A11yNode>) {
    let element = node.element();
    let (id, focusable, builder) = finished(element.as_ref());
    if builder.is_hidden() {
        return;
    }
    let children = node.children();
    let inner = builder.value().map(String::from).or_else(|| {
        children.iter().find_map(|child| {
            let (_, _, b) = finished(child.element().as_ref());
            b.value().map(String::from)
        })
    });
    let name = inner
        .or_else(|| builder.label().map(String::from))
        .unwrap_or_default();
    let area = node.layout().area;
    out.push(A11yNode {
        id,
        role: builder.role(),
        name,
        focusable: focusable == Focusable::Enabled,
        disabled: builder.is_disabled(),
        toggled: builder.toggled(),
        selected: builder.is_selected(),
        expanded: builder.is_expanded(),
        busy: builder.is_busy(),
        live: builder.live(),
        area: (
            area.min_x() / scale,
            area.min_y() / scale,
            area.width() / scale,
            area.height() / scale,
        ),
        visible: visible(node),
    });
    for child in &children {
        collect(child, scale, out);
    }
}

impl Harness {
    /// Every node of the window's accessibility tree, in tree order.
    pub fn a11y_nodes(&self) -> Vec<A11yNode> {
        let mut out = Vec::new();
        if let Some(root) = self.runner.find(|node, _| Some(node)) {
            #[expect(clippy::cast_possible_truncation, reason = "scales are 1 or 2")]
            collect(&root, self.scale as f32, &mut out);
        }
        out
    }

    /// The node holding the keyboard focus, if a named control holds it.
    pub fn focused(&mut self) -> Option<A11yNode> {
        let focus = self.runner.sync_and_update().focus;
        self.a11y_nodes().into_iter().find(|n| n.id == Some(focus))
    }

    /// Presses Tab until the focused control is named `name` (up to 80
    /// times); panics with the names passed otherwise.
    pub fn tab_to(&mut self, name: &str) {
        let mut seen = Vec::new();
        for _ in 0..80 {
            if let Some(node) = self.focused() {
                if node.name == name {
                    return;
                }
                seen.push(node.name);
            }
            self.tab();
        }
        panic!("Tab never reached {name:?}; it went through {seen:?}");
    }

    /// Presses Tab until the focused control's name contains `part`.
    pub fn tab_to_part(&mut self, part: &str) {
        let mut seen = Vec::new();
        for _ in 0..80 {
            if let Some(node) = self.focused() {
                if node.name.contains(part) {
                    return;
                }
                seen.push(node.name);
            }
            self.tab();
        }
        panic!("Tab never reached a control naming {part:?}; it went through {seen:?}");
    }

    /// Presses Tab until the focused control's name starts with `prefix`.
    pub fn tab_to_prefix(&mut self, prefix: &str) {
        let mut seen = Vec::new();
        for _ in 0..80 {
            if let Some(node) = self.focused() {
                if node.name.starts_with(prefix) {
                    return;
                }
                seen.push(node.name);
            }
            self.tab();
        }
        panic!("Tab never reached {prefix:?}; it went through {seen:?}");
    }

    /// Texts on screen cut at the top or bottom by the box holding them
    /// (a row of fixed height too short for the system's text size).
    pub fn clipped_texts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(root) = self.runner.find(|node, _| Some(node)) {
            clipped(&root, None, &mut out);
        }
        out
    }
}

fn clipped(node: &TestingNode, parent: Option<(f32, f32)>, out: &mut Vec<String>) {
    let area = node.layout().area;
    let element = node.element();
    if let (Some((top, bottom)), Some(label)) = (parent, Label::try_downcast(element.as_ref()))
        && visible(node)
        && (area.min_y() < top - 1. || area.max_y() > bottom + 1.)
    {
        out.push(label.text.to_string());
    }
    for child in node.children() {
        clipped(&child, Some((area.min_y(), area.max_y())), out);
    }
}
