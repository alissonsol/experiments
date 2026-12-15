//! Requirements: PRE-003, NET-004, NET-005, NET-007, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42881ff8-04d8-45d7-a2e8-71148f253131
//!
//! Pure merge of vOPNsense-owned [`XmlSection`]s into OPNsense's
//! `config.xml` (design 11.4, D07).
//!
//! * Whole-element xpaths (`interfaces/wan`, `vlans`, `unbound`,
//!   `OPNsense/IDS`, `system/webgui`, ...) replace the matching element, or
//!   insert it under its parent (created if missing).
//! * Shared lists hold user items next to vOPNsense items, so only items
//!   carrying the vOPNsense key are touched ([`merge_mode`]):
//!   `filter/rule`, `nat/rule` and `nat/outbound` rules, `gateways`
//!   gateway items (`gateway_item`), `staticroutes` routes (`route`) and
//!   `ppps` links (`ppp`) whose `<descr>` starts with `vop:`, and
//!   `OPNsense/Firewall/Alias` aliases whose `<name>` starts with `vop_`.
//!   Operator gateways, routes and PPP links are kept.
//! * The inspection CA entries of the trust store (`<ca>` at the document
//!   root, `<descr>` starting with `vop:inspection-ca:`) are merged the
//!   same way by [`merge_root_items`] with [`INSPECTION_CA_ITEMS`]; they
//!   are not an owned xpath of `POST /v1/config/apply`. Every existing vOPNsense item is removed
//!   and the new set is inserted as one block at the position of the first
//!   old one (or before the first user item, so `vop:` block rules keep
//!   precedence), which also removes items absent from the new set.
//! * Interface tombstones: an `interfaces/optN` section whose body is
//!   exactly the empty element `<optN/>` (what `vop_opnsense::config_xml::
//!   tombstone` renders for a removed VLAN child) deletes that interface
//!   element instead of replacing it with an empty one ([`tombstone_key`]).
//!   `opt1` is the management interface and is never deleted.
//! * Every byte outside the edited spans is preserved: the merge splices
//!   text into the original document using the element spans of
//!   [`crate::xml_dom`].

use crate::xml_dom::{self, Edit, Element, XmlError};
use std::collections::BTreeSet;
use vop_contracts::guest::XmlSection;

/// Root element of `config.xml`.
pub const ROOT: &str = "opnsense";
/// Indentation unit used when none can be detected.
pub const DEFAULT_INDENT: &str = "  ";

/// Key identifying vOPNsense items in shared lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKey {
    /// `<descr>` starting with `vop:`.
    DescrPrefix,
    /// `<name>` starting with `vop_`.
    NamePrefix,
    /// `<descr>` starting with `vop:inspection-ca:` (trust store `<ca>`).
    InspectionCaDescr,
}

impl ItemKey {
    /// Child element holding the key.
    pub fn field(self) -> &'static str {
        match self {
            ItemKey::DescrPrefix | ItemKey::InspectionCaDescr => "descr",
            ItemKey::NamePrefix => "name",
        }
    }

    /// Required prefix.
    pub fn prefix(self) -> &'static str {
        match self {
            ItemKey::DescrPrefix => "vop:",
            ItemKey::NamePrefix => "vop_",
            ItemKey::InspectionCaDescr => vop_contracts::guest::trust::INSPECTION_CA_DESCR_PREFIX,
        }
    }
}

/// Shared-list merge specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemsSpec {
    /// Path of the wrapper element below the root.
    pub wrapper_path: &'static [&'static str],
    /// Path from the wrapper to the item container (empty: the wrapper).
    pub item_rel: &'static [&'static str],
    /// Item element name.
    pub item: &'static str,
    /// Item key.
    pub key: ItemKey,
    /// The section may be a bare sequence of items.
    pub sequence_ok: bool,
    /// Other wrapper children are settings replaced by name.
    pub settings_ok: bool,
}

impl ItemsSpec {
    /// Wrapper element name.
    pub fn wrapper_name(&self) -> &'static str {
        self.wrapper_path.last().copied().unwrap_or(ROOT)
    }

    /// Container path below the root.
    pub fn container_path(&self) -> Vec<&'static str> {
        self.wrapper_path
            .iter()
            .chain(self.item_rel)
            .copied()
            .collect()
    }
}

/// How an xpath is merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeMode {
    /// Replace (or insert) the single element.
    Replace,
    /// Merge vOPNsense items of a shared list.
    Items(ItemsSpec),
}

/// Merge mode of an owned xpath.
pub fn merge_mode(xpath: &str) -> MergeMode {
    match xpath {
        "filter/rule" => MergeMode::Items(ItemsSpec {
            wrapper_path: &["filter"],
            item_rel: &[],
            item: "rule",
            key: ItemKey::DescrPrefix,
            sequence_ok: true,
            settings_ok: false,
        }),
        "nat/rule" => MergeMode::Items(ItemsSpec {
            wrapper_path: &["nat"],
            item_rel: &[],
            item: "rule",
            key: ItemKey::DescrPrefix,
            sequence_ok: true,
            settings_ok: false,
        }),
        "nat/outbound" => MergeMode::Items(ItemsSpec {
            wrapper_path: &["nat", "outbound"],
            item_rel: &[],
            item: "rule",
            key: ItemKey::DescrPrefix,
            sequence_ok: false,
            settings_ok: true,
        }),
        "gateways" => MergeMode::Items(ItemsSpec {
            wrapper_path: &["gateways"],
            item_rel: &[],
            item: "gateway_item",
            key: ItemKey::DescrPrefix,
            sequence_ok: false,
            settings_ok: false,
        }),
        "staticroutes" => MergeMode::Items(ItemsSpec {
            wrapper_path: &["staticroutes"],
            item_rel: &[],
            item: "route",
            key: ItemKey::DescrPrefix,
            sequence_ok: false,
            settings_ok: false,
        }),
        "ppps" => MergeMode::Items(ItemsSpec {
            wrapper_path: &["ppps"],
            item_rel: &[],
            item: "ppp",
            key: ItemKey::DescrPrefix,
            sequence_ok: false,
            settings_ok: false,
        }),
        "OPNsense/Firewall/Alias" => MergeMode::Items(ItemsSpec {
            wrapper_path: &["OPNsense", "Firewall", "Alias"],
            item_rel: &["aliases"],
            item: "alias",
            key: ItemKey::NamePrefix,
            sequence_ok: false,
            settings_ok: false,
        }),
        _ => MergeMode::Replace,
    }
}

/// What a section did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionAction {
    /// An existing element was replaced.
    Replaced,
    /// The element did not exist and was inserted.
    Inserted,
    /// An interface tombstone deleted the existing element.
    Deleted,
    /// An interface tombstone named an element that does not exist.
    AlreadyAbsent,
    /// Shared-list merge.
    ItemsMerged {
        /// vOPNsense items removed (replaced or dropped).
        removed: usize,
        /// Items inserted.
        inserted: usize,
        /// Settings elements replaced or inserted.
        settings: usize,
    },
}

/// Per-section result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionChange {
    /// Xpath.
    pub xpath: String,
    /// Action.
    pub action: SectionAction,
}

/// Merge result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    /// The merged document.
    pub xml: String,
    /// Changes in section order.
    pub changes: Vec<SectionChange>,
}

fn structure(msg: impl Into<String>) -> XmlError {
    XmlError::Structure(msg.into())
}

fn parse_root(doc: &str) -> Result<Element, XmlError> {
    let root = xml_dom::parse_document(doc)?;
    if root.name != ROOT {
        return Err(structure(format!(
            "root element is <{}>, expected <{ROOT}>",
            root.name
        )));
    }
    Ok(root)
}

/// Indentation unit of `parent`'s children (default two spaces).
fn indent_unit(src: &str, parent: &Element) -> String {
    let pi = xml_dom::line_indent(src, parent.start);
    parent
        .children
        .first()
        .map(|c| xml_dom::line_indent(src, c.start))
        .and_then(|ci| {
            ci.strip_prefix(pi)
                .filter(|u| !u.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| DEFAULT_INDENT.to_owned())
}

/// Edit appending `items` as the last children of `parent`.
fn insert_end_edit(src: &str, parent: &Element, items: &[&str]) -> Edit {
    let pi = xml_dom::line_indent(src, parent.start).to_owned();
    let ci = format!("{pi}{}", indent_unit(src, parent));
    if parent.self_closing {
        let raw = &src[parent.start..parent.end];
        let open = raw.strip_suffix("/>").unwrap_or(raw).trim_end();
        let mut text = format!("{open}>");
        for it in items {
            text.push('\n');
            text.push_str(&ci);
            text.push_str(&xml_dom::reindent(it, &ci));
        }
        text.push('\n');
        text.push_str(&pi);
        text.push_str(&format!("</{}>", parent.name));
        return Edit {
            start: parent.start,
            end: parent.end,
            text,
        };
    }
    let inner = &src[parent.inner_start..parent.inner_end];
    let trailing_start = parent.inner_start + inner.trim_end().len();
    let trailing = &src[trailing_start..parent.inner_end];
    if let Some(nl) = trailing.rfind('\n') {
        let at = trailing_start + nl + 1;
        let text: String = items
            .iter()
            .map(|it| format!("{ci}{}\n", xml_dom::reindent(it, &ci)))
            .collect();
        Edit {
            start: at,
            end: at,
            text,
        }
    } else {
        let mut text: String = items
            .iter()
            .map(|it| format!("\n{ci}{}", xml_dom::reindent(it, &ci)))
            .collect();
        text.push('\n');
        text.push_str(&pi);
        Edit {
            start: parent.inner_end,
            end: parent.inner_end,
            text,
        }
    }
}

/// Block of items for insertion at a position indented by `indent`.
fn block(items: &[&str], indent: &str) -> String {
    items
        .iter()
        .map(|it| xml_dom::reindent(it, indent))
        .collect::<Vec<_>>()
        .join(&format!("\n{indent}"))
}

/// Edit inserting `items` before `el` (same indentation).
fn insert_before_edit(src: &str, el: &Element, items: &[&str]) -> Edit {
    let indent = xml_dom::line_indent(src, el.start);
    let mut text = block(items, indent);
    text.push('\n');
    text.push_str(indent);
    Edit {
        start: el.start,
        end: el.start,
        text,
    }
}

/// Edit removing `el` with its line break and indentation.
fn removal_edit(src: &str, el: &Element) -> Edit {
    let bytes = src.as_bytes();
    let mut start = el.start;
    while start > 0 && matches!(bytes[start - 1], b' ' | b'\t') {
        start -= 1;
    }
    if start > 0 && bytes[start - 1] == b'\n' {
        start -= 1;
        if start > 0 && bytes[start - 1] == b'\r' {
            start -= 1;
        }
    } else {
        start = el.start;
    }
    Edit {
        start,
        end: el.end,
        text: String::new(),
    }
}

/// Nested empty skeleton for `segs`, its first line at `indent`.
fn skeleton(segs: &[&str], indent: &str, unit: &str) -> String {
    match segs {
        [] => String::new(),
        [only] => format!("<{only}>\n{indent}</{only}>"),
        [first, rest @ ..] => {
            let inner_indent = format!("{indent}{unit}");
            format!(
                "<{first}>\n{inner_indent}{}\n{indent}</{first}>",
                skeleton(rest, &inner_indent, unit)
            )
        }
    }
}

/// Creates missing elements along `path` (below the root).
fn ensure_path(mut doc: String, path: &[&str]) -> Result<String, XmlError> {
    loop {
        let root = parse_root(&doc)?;
        let mut parent = &root;
        let mut missing = None;
        for (i, seg) in path.iter().enumerate() {
            match parent.child(seg) {
                Some(c) => parent = c,
                None => {
                    missing = Some(i);
                    break;
                }
            }
        }
        let Some(i) = missing else {
            return Ok(doc);
        };
        let pi = xml_dom::line_indent(&doc, parent.start);
        let unit = indent_unit(&doc, parent);
        let sk = skeleton(&path[i..], &format!("{pi}{unit}"), &unit);
        let edit = insert_end_edit(&doc, parent, &[sk.as_str()]);
        doc = xml_dom::apply_edits(&doc, vec![edit])?;
    }
}

/// Interface key of a tombstone section: `interfaces/optN` (N >= 2) whose
/// trimmed body is exactly `<optN/>`. `Ok(None)` for every other section;
/// an error for a tombstone of a protected interface (`wan`, `lan`, the
/// management interface `opt1`).
pub fn tombstone_key(section: &XmlSection) -> Result<Option<&str>, XmlError> {
    let Some(key) = section.xpath.strip_prefix("interfaces/") else {
        return Ok(None);
    };
    let body = section.xml.trim();
    if body
        .strip_prefix('<')
        .and_then(|b| b.strip_suffix("/>"))
        .map(str::trim_end)
        != Some(key)
    {
        return Ok(None);
    }
    match key.strip_prefix("opt").and_then(|n| n.parse::<u32>().ok()) {
        Some(n) if n >= 2 => Ok(Some(key)),
        _ => Err(structure(format!("interface {key} cannot be deleted"))),
    }
}

fn merge_tombstone(doc: String, key: &str) -> Result<(String, SectionAction), XmlError> {
    let root = parse_root(&doc)?;
    let Some(ifaces) = root.child("interfaces") else {
        return Ok((doc, SectionAction::AlreadyAbsent));
    };
    if ifaces.count_named(key) > 1 {
        return Err(structure(format!(
            "interfaces/{key} is ambiguous: several <{key}> elements"
        )));
    }
    match ifaces.child(key) {
        Some(existing) => {
            let edit = removal_edit(&doc, existing);
            Ok((
                xml_dom::apply_edits(&doc, vec![edit])?,
                SectionAction::Deleted,
            ))
        }
        None => Ok((doc, SectionAction::AlreadyAbsent)),
    }
}

fn merge_replace(doc: String, section: &XmlSection) -> Result<(String, SectionAction), XmlError> {
    let segs: Vec<&str> = section.xpath.split('/').collect();
    let (last, parent_path) = segs.split_last().ok_or_else(|| structure("empty xpath"))?;
    let frags = xml_dom::parse_fragment(section.xml.trim())?;
    match frags.as_slice() {
        [one] if one.name == *last => {}
        _ => {
            return Err(structure(format!(
                "section {} must be a single <{last}> element",
                section.xpath
            )));
        }
    }
    let new_xml = section.xml.trim();
    let doc = ensure_path(doc, parent_path)?;
    let root = parse_root(&doc)?;
    let parent = root
        .find_path(parent_path)
        .ok_or_else(|| structure(format!("parent of {} missing", section.xpath)))?;
    if parent.count_named(last) > 1 {
        return Err(structure(format!(
            "{} is ambiguous: several <{last}> elements",
            section.xpath
        )));
    }
    let (edit, action) = match parent.child(last) {
        Some(existing) => (
            Edit {
                start: existing.start,
                end: existing.end,
                text: xml_dom::reindent(new_xml, xml_dom::line_indent(&doc, existing.start)),
            },
            SectionAction::Replaced,
        ),
        None => (
            insert_end_edit(&doc, parent, &[new_xml]),
            SectionAction::Inserted,
        ),
    };
    Ok((xml_dom::apply_edits(&doc, vec![edit])?, action))
}

/// Items and settings extracted from a section body (raw slices).
struct Extracted<'a> {
    items: Vec<&'a str>,
    settings: Vec<(String, &'a str)>,
}

fn extract<'a>(spec: &ItemsSpec, xpath: &str, xml: &'a str) -> Result<Extracted<'a>, XmlError> {
    let frags = xml_dom::parse_fragment(xml)?;
    let raw = |e: &Element| &xml[e.start..e.end];
    let mut out = Extracted {
        items: Vec::new(),
        settings: Vec::new(),
    };
    let item_holder_name = spec.item_rel.first().copied().unwrap_or(spec.item);
    let check_key = |e: &Element| -> Result<String, XmlError> {
        let key = e.child_text(spec.key.field()).unwrap_or_default();
        if key.len() <= spec.key.prefix().len() || !key.starts_with(spec.key.prefix()) {
            return Err(structure(format!(
                "{xpath}: every <{}> needs <{}> starting with {:?}",
                spec.item,
                spec.key.field(),
                spec.key.prefix()
            )));
        }
        Ok(key)
    };
    let mut keys = BTreeSet::new();
    let mut push_item = |e: &Element, out: &mut Extracted<'a>| -> Result<(), XmlError> {
        let key = check_key(e)?;
        if !keys.insert(key.clone()) {
            return Err(structure(format!("{xpath}: duplicate item key {key:?}")));
        }
        out.items.push(raw(e));
        Ok(())
    };
    match frags.as_slice() {
        [w] if w.name == spec.wrapper_name() => {
            for c in &w.children {
                if c.name == item_holder_name {
                    if spec.item_rel.is_empty() {
                        push_item(c, &mut out)?;
                    } else {
                        for it in &c.children {
                            if it.name != spec.item {
                                return Err(structure(format!(
                                    "{xpath}: unexpected <{}> in <{item_holder_name}>",
                                    it.name
                                )));
                            }
                            push_item(it, &mut out)?;
                        }
                    }
                } else if spec.settings_ok {
                    if out.settings.iter().any(|(n, _)| *n == c.name) {
                        return Err(structure(format!(
                            "{xpath}: duplicate setting <{}>",
                            c.name
                        )));
                    }
                    out.settings.push((c.name.clone(), raw(c)));
                } else {
                    return Err(structure(format!("{xpath}: unexpected <{}>", c.name)));
                }
            }
        }
        items
            if spec.sequence_ok
                && !items.is_empty()
                && items.iter().all(|e| e.name == spec.item) =>
        {
            for e in items {
                push_item(e, &mut out)?;
            }
        }
        _ => {
            return Err(structure(format!(
                "{xpath}: expected <{}> wrapper{}",
                spec.wrapper_name(),
                if spec.sequence_ok {
                    format!(" or a sequence of <{}>", spec.item)
                } else {
                    String::new()
                }
            )));
        }
    }
    Ok(out)
}

fn merge_items(
    doc: String,
    section: &XmlSection,
    spec: &ItemsSpec,
) -> Result<(String, SectionAction), XmlError> {
    let ex = extract(spec, &section.xpath, section.xml.trim())?;
    let container_path = spec.container_path();
    let mut doc = ensure_path(doc, &container_path)?;

    for (name, raw) in &ex.settings {
        let root = parse_root(&doc)?;
        let wrapper = root
            .find_path(spec.wrapper_path)
            .ok_or_else(|| structure("wrapper missing"))?;
        if wrapper.count_named(name) > 1 {
            return Err(structure(format!(
                "{}: setting <{name}> is ambiguous",
                section.xpath
            )));
        }
        let edit = match (wrapper.child(name), wrapper.children.first()) {
            (Some(existing), _) => Edit {
                start: existing.start,
                end: existing.end,
                text: xml_dom::reindent(raw, xml_dom::line_indent(&doc, existing.start)),
            },
            (None, Some(first)) => insert_before_edit(&doc, first, &[raw]),
            (None, None) => insert_end_edit(&doc, wrapper, &[raw]),
        };
        doc = xml_dom::apply_edits(&doc, vec![edit])?;
    }

    let root = parse_root(&doc)?;
    let container = root
        .find_path(&container_path)
        .ok_or_else(|| structure("container missing"))?;
    let ours: Vec<&Element> = container
        .children_named(spec.item)
        .filter(|e| {
            e.child_text(spec.key.field())
                .is_some_and(|k| k.starts_with(spec.key.prefix()))
        })
        .collect();
    let mut edits = Vec::new();
    match (ours.split_first(), ex.items.is_empty()) {
        (Some((first, rest)), items_empty) => {
            if items_empty {
                edits.push(removal_edit(&doc, first));
            } else {
                edits.push(Edit {
                    start: first.start,
                    end: first.end,
                    text: block(&ex.items, xml_dom::line_indent(&doc, first.start)),
                });
            }
            edits.extend(rest.iter().map(|e| removal_edit(&doc, e)));
        }
        (None, false) => match container.children_named(spec.item).next() {
            Some(first_user) => edits.push(insert_before_edit(&doc, first_user, &ex.items)),
            None => edits.push(insert_end_edit(&doc, container, &ex.items)),
        },
        (None, true) => {}
    }
    let action = SectionAction::ItemsMerged {
        removed: ours.len(),
        inserted: ex.items.len(),
        settings: ex.settings.len(),
    };
    Ok((xml_dom::apply_edits(&doc, edits)?, action))
}

/// Trust store `<ca>` entries of the inspection CA, directly below the
/// `<opnsense>` root.
pub const INSPECTION_CA_ITEMS: ItemsSpec = ItemsSpec {
    wrapper_path: &[],
    item_rel: &[],
    item: "ca",
    key: ItemKey::InspectionCaDescr,
    sequence_ok: false,
    settings_ok: false,
};

/// Replaces the items of `spec` that carry its key with `items` (raw
/// elements, each keyed), keeping every other item; `label` names the set
/// in errors and the change record.
pub fn merge_root_items(
    original: &str,
    label: &str,
    spec: &ItemsSpec,
    items: &[String],
) -> Result<MergeOutcome, XmlError> {
    parse_root(original)?;
    let wrapper = spec.wrapper_name();
    let mut body = format!("<{wrapper}>");
    for it in items {
        body.push('\n');
        body.push_str(it.trim());
    }
    body.push_str(&format!("\n</{wrapper}>"));
    let section = XmlSection {
        xpath: label.to_owned(),
        xml: body,
    };
    let (xml, action) = merge_items(original.to_owned(), &section, spec)?;
    parse_root(&xml)?;
    Ok(MergeOutcome {
        xml,
        changes: vec![SectionChange {
            xpath: label.to_owned(),
            action,
        }],
    })
}

/// Which `<ca>` entries [`strip_ca_keys`] touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaKeyScope {
    /// Only the vOPNsense inspection CA entries ([`INSPECTION_CA_ITEMS`]).
    Inspection,
    /// Every `<ca>` entry of the trust store.
    All,
}

/// Removes the `<prv>` elements of the root `<ca>` entries in `scope`;
/// returns the new document and the number of keys removed. Every other
/// byte is preserved.
pub fn strip_ca_keys(doc: &str, scope: CaKeyScope) -> Result<(String, u32), XmlError> {
    let root = parse_root(doc)?;
    let key = INSPECTION_CA_ITEMS.key;
    let edits: Vec<Edit> = root
        .children_named(INSPECTION_CA_ITEMS.item)
        .filter(|ca| {
            scope == CaKeyScope::All
                || ca
                    .child_text(key.field())
                    .is_some_and(|d| d.starts_with(key.prefix()))
        })
        .flat_map(|ca| ca.children_named("prv"))
        .map(|prv| removal_edit(doc, prv))
        .collect();
    let n = u32::try_from(edits.len()).unwrap_or(u32::MAX);
    if edits.is_empty() {
        return Ok((doc.to_owned(), 0));
    }
    let out = xml_dom::apply_edits(doc, edits)?;
    parse_root(&out)?;
    Ok((out, n))
}

/// Merges `sections` into `original`. Sections are validated (ownership,
/// no DOCTYPE), xpaths must be unique, and the result must parse with the
/// `<opnsense>` root.
pub fn merge_sections(original: &str, sections: &[XmlSection]) -> Result<MergeOutcome, XmlError> {
    let mut seen = BTreeSet::new();
    for s in sections {
        s.validate().map_err(|e| structure(e.to_string()))?;
        if !seen.insert(s.xpath.as_str()) {
            return Err(structure(format!("duplicate section {}", s.xpath)));
        }
    }
    parse_root(original)?;
    let mut doc = original.to_owned();
    let mut changes = Vec::with_capacity(sections.len());
    for s in sections {
        let (next, action) = match (tombstone_key(s)?, merge_mode(&s.xpath)) {
            (Some(key), _) => merge_tombstone(doc, key)?,
            (None, MergeMode::Replace) => merge_replace(doc, s)?,
            (None, MergeMode::Items(spec)) => merge_items(doc, s, &spec)?,
        };
        doc = next;
        changes.push(SectionChange {
            xpath: s.xpath.clone(),
            action,
        });
    }
    parse_root(&doc)?;
    Ok(MergeOutcome { xml: doc, changes })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("testdata/config.xml");

    fn sec(xpath: &str, xml: &str) -> XmlSection {
        XmlSection {
            xpath: xpath.into(),
            xml: xml.into(),
        }
    }

    /// Sections exercising every merge mode against the fixture.
    fn golden_sections() -> Vec<XmlSection> {
        vec![
            sec(
                "interfaces/lan",
                "<lan>\n  <if>vtnet1</if>\n  <descr>LAN</descr>\n  <enable>1</enable>\n  <ipaddr>192.168.10.1</ipaddr>\n  <subnet>24</subnet>\n  <ipaddrv6>track6</ipaddrv6>\n</lan>",
            ),
            sec(
                "interfaces/opt2",
                "<opt2>\n  <if>vtnet1_vlan30</if>\n  <descr>IOT</descr>\n  <enable>1</enable>\n  <ipaddr>10.30.0.1</ipaddr>\n  <subnet>24</subnet>\n</opt2>",
            ),
            sec(
                "vlans",
                "<vlans>\n  <vlan uuid=\"7c1e0c62-0000-4000-8000-000000000020\">\n    <if>vtnet1</if>\n    <tag>20</tag>\n    <descr>vop:vlan20</descr>\n    <vlanif>vtnet1_vlan20</vlanif>\n  </vlan>\n  <vlan uuid=\"7c1e0c62-0000-4000-8000-000000000030\">\n    <if>vtnet1</if>\n    <tag>30</tag>\n    <descr>vop:vlan30</descr>\n    <vlanif>vtnet1_vlan30</vlanif>\n  </vlan>\n</vlans>",
            ),
            sec(
                "filter/rule",
                "<rule>\n  <type>block</type>\n  <interface>lan,opt1,opt2</interface>\n  <ipprotocol>inet46</ipprotocol>\n  <source><address>vop_inspect_down4</address></source>\n  <destination><any>1</any></destination>\n  <quick>1</quick>\n  <descr>vop:inspect-down</descr>\n</rule>\n<rule>\n  <type>pass</type>\n  <interface>opt2</interface>\n  <ipprotocol>inet</ipprotocol>\n  <source><network>opt2</network></source>\n  <destination><any>1</any></destination>\n  <descr>vop:iot-default &amp; allow</descr>\n</rule>",
            ),
            sec(
                "nat/outbound",
                "<outbound>\n  <mode>hybrid</mode>\n  <rule>\n    <interface>wan</interface>\n    <source><network>opt2</network></source>\n    <destination><any>1</any></destination>\n    <target>wanip</target>\n    <descr>vop:nat-iot</descr>\n  </rule>\n</outbound>",
            ),
            sec(
                "OPNsense/Firewall/Alias",
                "<Alias>\n  <aliases>\n    <alias uuid=\"5d2e0000-0000-4000-8000-000000000001\">\n      <enabled>1</enabled>\n      <name>vop_enrolled4</name>\n      <type>external</type>\n      <description>vOPNsense enrolled IPv4 clients</description>\n    </alias>\n    <alias uuid=\"5d2e0000-0000-4000-8000-000000000003\">\n      <enabled>1</enabled>\n      <name>vop_probe_clients</name>\n      <type>external</type>\n      <description>vOPNsense probe</description>\n    </alias>\n  </aliases>\n</Alias>",
            ),
            sec(
                "OPNsense/cicap",
                "<cicap version=\"1.0.1\">\n  <general>\n    <enabled>1</enabled>\n  </general>\n</cicap>",
            ),
            sec("system/ssh", "<ssh>\n  <group>admins</group>\n</ssh>"),
        ]
    }

    /// Cross-component contract with vop-opnsense: the controller's
    /// rendered apply (golden written by vop-opnsense's
    /// `rendered_apply_matches_the_guestd_contract_golden`) validates, and
    /// every section merges into a real config.xml, idempotently.
    #[test]
    fn controller_rendered_apply_is_accepted() {
        let apply: vop_contracts::guest::ConfigApply =
            serde_json::from_str(include_str!("testdata/rendered_apply.json"))
                .expect("rendered apply");
        apply.validate().expect("contract validation");
        assert!(
            apply.sections.len() > 10,
            "the golden covers the full render"
        );
        for s in &apply.sections {
            merge_sections(FIXTURE, std::slice::from_ref(s))
                .unwrap_or_else(|e| panic!("section {} refused: {e}", s.xpath));
        }
        let out = merge_sections(FIXTURE, &apply.sections).expect("all sections");
        let again = merge_sections(&out.xml, &apply.sections).expect("re-apply");
        assert_eq!(again.xml, out.xml, "re-applying the same render is a no-op");
    }

    #[test]
    fn golden_merge_of_realistic_config() {
        let out = merge_sections(FIXTURE, &golden_sections()).expect("merge");
        let golden_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/testdata/config.merged.xml"
        );
        if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
            std::fs::write(golden_path, &out.xml).expect("write golden");
        }
        assert_eq!(
            out.xml,
            include_str!("testdata/config.merged.xml"),
            "golden mismatch"
        );
        assert_eq!(
            out.changes
                .iter()
                .map(|c| c.action.clone())
                .collect::<Vec<_>>(),
            vec![
                SectionAction::Replaced,
                SectionAction::Inserted,
                SectionAction::Replaced,
                SectionAction::ItemsMerged {
                    removed: 2,
                    inserted: 2,
                    settings: 0
                },
                SectionAction::ItemsMerged {
                    removed: 1,
                    inserted: 1,
                    settings: 1
                },
                SectionAction::ItemsMerged {
                    removed: 2,
                    inserted: 2,
                    settings: 0
                },
                SectionAction::Inserted,
                SectionAction::Replaced,
            ]
        );
    }

    #[test]
    fn semantics_of_merged_config() {
        let out = merge_sections(FIXTURE, &golden_sections()).expect("merge");
        let root = xml_dom::parse_document(&out.xml).expect("parse back");
        // User items and unowned sections are preserved.
        let filter = root.child("filter").expect("filter");
        let descrs: Vec<String> = filter
            .children_named("rule")
            .filter_map(|r| r.child_text("descr"))
            .collect();
        assert_eq!(
            descrs,
            vec![
                "Default allow LAN to any rule",
                "vop:inspect-down",
                "vop:iot-default & allow",
                "Default allow LAN IPv6 to any rule",
                "user: allow ssh to nas"
            ]
        );
        assert!(
            !out.xml.contains("vop:stale-rule"),
            "absent vop item removed"
        );
        let aliases = root
            .find_path(&["OPNsense", "Firewall", "Alias", "aliases"])
            .expect("aliases");
        let names: Vec<String> = aliases
            .children_named("alias")
            .filter_map(|a| a.child_text("name"))
            .collect();
        assert_eq!(
            names,
            vec!["user_nas", "vop_enrolled4", "vop_probe_clients"]
        );
        let outbound = root.find_path(&["nat", "outbound"]).expect("outbound");
        assert_eq!(outbound.child_text("mode").as_deref(), Some("hybrid"));
        let out_descrs: Vec<String> = outbound
            .children_named("rule")
            .filter_map(|r| r.child_text("descr"))
            .collect();
        assert_eq!(out_descrs, vec!["user: nas outbound", "vop:nat-iot"]);
        assert_eq!(
            root.find_path(&["interfaces", "lan", "ipaddr"])
                .map(|e| e.text.as_str()),
            Some("192.168.10.1")
        );
        assert_eq!(
            root.find_path(&["interfaces", "opt2", "if"])
                .map(|e| e.text.as_str()),
            Some("vtnet1_vlan30")
        );
        assert!(root.find_path(&["interfaces", "wan"]).is_some());
        assert!(
            root.find_path(&["OPNsense", "cicap", "general", "enabled"])
                .is_some()
        );
        assert!(
            root.find_path(&["system", "user"]).is_some(),
            "unowned system/user kept"
        );
        assert!(root.find_path(&["system", "ssh", "group"]).is_some());
        // Byte preservation: everything before the first edited section is identical.
        let first_edit = FIXTURE.find("<ssh>").expect("ssh");
        assert_eq!(&out.xml[..first_edit], &FIXTURE[..first_edit]);
        // The tail after the last owned section (nothing after </opnsense> changes).
        assert!(out.xml.ends_with("</opnsense>\n"));
        // Idempotence: merging the same sections again changes nothing.
        let again = merge_sections(&out.xml, &golden_sections()).expect("again");
        assert_eq!(again.xml, out.xml);
    }

    #[test]
    fn untouched_bytes_are_preserved_exactly() {
        let s = vec![sec("system/ssh", "<ssh>\n  <group>admins</group>\n</ssh>")];
        let out = merge_sections(FIXTURE, &s).expect("merge");
        let start = FIXTURE.find("<ssh>").expect("ssh");
        let end = FIXTURE.find("</ssh>").expect("/ssh") + "</ssh>".len();
        assert_eq!(&out.xml[..start], &FIXTURE[..start]);
        let tail = &FIXTURE[end..];
        assert!(out.xml.ends_with(tail));
        assert_eq!(merge_sections(FIXTURE, &[]).expect("noop").xml, FIXTURE);
    }

    #[test]
    fn empty_item_sets_remove_all_vop_items() {
        let out = merge_sections(
            FIXTURE,
            &[
                sec("filter/rule", "<filter/>"),
                sec("nat/rule", "<nat></nat>"),
            ],
        )
        .expect("merge");
        let root = xml_dom::parse_document(&out.xml).expect("parse");
        let filter = root.child("filter").expect("filter");
        assert!(filter.children_named("rule").all(|r| {
            !r.child_text("descr")
                .unwrap_or_default()
                .starts_with("vop:")
        }));
        assert_eq!(filter.count_named("rule"), 3);
        assert_eq!(
            out.changes[0].action,
            SectionAction::ItemsMerged {
                removed: 2,
                inserted: 0,
                settings: 0
            }
        );
        assert_eq!(
            out.changes[1].action,
            SectionAction::ItemsMerged {
                removed: 0,
                inserted: 0,
                settings: 0
            }
        );
        // No blank lines left behind.
        assert!(!out.xml.contains("\n\n"));
    }

    #[test]
    fn creates_missing_parents_and_handles_minimal_documents() {
        let minimal = "<?xml version=\"1.0\"?>\n<opnsense>\n  <system>\n    <hostname>x</hostname>\n  </system>\n</opnsense>\n";
        let out = merge_sections(
            minimal,
            &[
                sec(
                    "nat/rule",
                    "<rule><descr>vop:rdr80</descr><target>127.0.0.1</target></rule>",
                ),
                sec(
                    "OPNsense/Firewall/Alias",
                    "<Alias><aliases><alias><name>vop_x</name></alias></aliases></Alias>",
                ),
                sec("unbound", "<unbound><enable>1</enable></unbound>"),
                sec("nat/outbound", "<outbound><mode>hybrid</mode></outbound>"),
            ],
        )
        .expect("merge");
        let root = xml_dom::parse_document(&out.xml).expect("parse");
        assert!(root.find_path(&["nat", "rule", "target"]).is_some());
        assert!(
            root.find_path(&["OPNsense", "Firewall", "Alias", "aliases", "alias", "name"])
                .is_some()
        );
        assert!(root.find_path(&["unbound", "enable"]).is_some());
        assert_eq!(
            root.find_path(&["nat", "outbound", "mode"])
                .map(|e| e.text.as_str()),
            Some("hybrid")
        );
        assert_eq!(out.changes[2].action, SectionAction::Inserted);
        // Self-closing parents are expanded; inline parents get newlines.
        let tiny = "<opnsense><filter/><interfaces><wan><if>vtnet0</if></wan></interfaces><nat><outbound/></nat></opnsense>";
        let out = merge_sections(
            tiny,
            &[
                sec("filter/rule", "<rule><descr>vop:a</descr></rule>"),
                sec("interfaces/opt1", "<opt1><if>vtnet1_vlan20</if></opt1>"),
                sec("nat/outbound", "<outbound><mode>hybrid</mode></outbound>"),
            ],
        )
        .expect("tiny");
        let root = xml_dom::parse_document(&out.xml).expect("parse");
        assert!(root.find_path(&["filter", "rule"]).is_some());
        assert!(root.find_path(&["interfaces", "opt1"]).is_some());
        assert!(root.find_path(&["nat", "outbound", "mode"]).is_some());
        assert!(out.xml.contains("<filter>\n"));
    }

    #[test]
    fn settings_insert_before_existing_children() {
        let doc = "<opnsense>\n  <nat>\n    <outbound>\n      <rule><descr>user</descr></rule>\n    </outbound>\n  </nat>\n</opnsense>\n";
        let out = merge_sections(
            doc,
            &[sec(
                "nat/outbound",
                "<outbound><mode>hybrid</mode></outbound>",
            )],
        )
        .expect("m");
        assert!(
            out.xml
                .contains("<outbound>\n      <mode>hybrid</mode>\n      <rule>"),
            "{}",
            out.xml
        );
    }

    #[test]
    fn rejects_invalid_sections() {
        let cases = vec![
            vec![sec("system/user", "<user/>")],
            vec![sec("unbound", "<unbound/>"), sec("unbound", "<unbound/>")],
            vec![sec("unbound", "<dnsmasq/>")],
            vec![sec("unbound", "<unbound/><unbound/>")],
            vec![sec("unbound", "<unbound>")],
            vec![sec("filter/rule", "<rule><descr>user rule</descr></rule>")],
            vec![sec("filter/rule", "<rule><descr>vop:</descr></rule>")],
            vec![sec(
                "filter/rule",
                "<rule><descr>vop:a</descr></rule><rule><descr>vop:a</descr></rule>",
            )],
            vec![sec("filter/rule", "<filter><other/></filter>")],
            vec![sec("filter/rule", "<rule><descr>vop:a</descr></rule><x/>")],
            vec![sec("nat/outbound", "<rule><descr>vop:a</descr></rule>")],
            vec![sec(
                "nat/outbound",
                "<outbound><mode>a</mode><mode>b</mode></outbound>",
            )],
            vec![sec(
                "OPNsense/Firewall/Alias",
                "<Alias><aliases><bogus/></aliases></Alias>",
            )],
            vec![sec("OPNsense/Firewall/Alias", "<Alias><geoip/></Alias>")],
            vec![sec(
                "OPNsense/Firewall/Alias",
                "<Alias><aliases><alias><name>user</name></alias></aliases></Alias>",
            )],
        ];
        for c in cases {
            assert!(merge_sections(FIXTURE, &c).is_err(), "{c:?}");
        }
        assert!(merge_sections("<pfsense/>", &[]).is_err());
        let dup = "<opnsense><interfaces><wan/><wan/></interfaces><nat><outbound><mode/><mode/></outbound></nat></opnsense>";
        assert!(merge_sections(dup, &[sec("interfaces/wan", "<wan/>")]).is_err());
        assert!(
            merge_sections(
                dup,
                &[sec("nat/outbound", "<outbound><mode>x</mode></outbound>")]
            )
            .is_err()
        );
    }

    #[test]
    fn modes_and_keys() {
        assert_eq!(merge_mode("unbound"), MergeMode::Replace);
        let MergeMode::Items(a) = merge_mode("OPNsense/Firewall/Alias") else {
            panic!("items")
        };
        assert_eq!(
            a.container_path(),
            vec!["OPNsense", "Firewall", "Alias", "aliases"]
        );
        assert_eq!(a.wrapper_name(), "Alias");
        assert_eq!(ItemKey::NamePrefix.field(), "name");
        assert_eq!(ItemKey::DescrPrefix.prefix(), "vop:");
        assert_eq!(skeleton(&[], "", "  "), "");
    }

    #[test]
    fn tombstone_deletes_the_interface_element() {
        let out = merge_sections(FIXTURE, &[sec("interfaces/opt9", "<opt9/>")]).expect("merge");
        assert_eq!(out.changes[0].action, SectionAction::Deleted);
        let root = parse_root(&out.xml).expect("parse");
        let ifaces = root.child("interfaces").expect("interfaces");
        assert!(ifaces.child("opt9").is_none());
        assert!(ifaces.child("opt1").is_some() && ifaces.child("lo0").is_some());
        assert!(
            out.xml.contains("    </opt1>\n    <lo0>"),
            "no blank line left behind"
        );
        // References elsewhere (e.g. a user rule naming opt9) are untouched.
        assert!(out.xml.contains("<interfaces>opt9</interfaces>"));

        let again =
            merge_sections(&out.xml, &[sec("interfaces/opt9", " <opt9 /> ")]).expect("idempotent");
        assert_eq!(again.changes[0].action, SectionAction::AlreadyAbsent);
        assert_eq!(again.xml, out.xml);
        let bare = merge_sections("<opnsense/>", &[sec("interfaces/opt4", "<opt4/>")])
            .expect("no interfaces");
        assert_eq!(bare.changes[0].action, SectionAction::AlreadyAbsent);
    }

    #[test]
    fn tombstone_rules() {
        let k = |x: &str, b: &str| tombstone_key(&sec(x, b)).map(|o| o.map(str::to_owned));
        assert_eq!(
            k("interfaces/opt2", "<opt2/>").expect("ok"),
            Some("opt2".to_owned())
        );
        // A non-empty body is a replacement, not a deletion.
        assert_eq!(
            k("interfaces/opt2", "<opt2><if>x</if></opt2>").expect("ok"),
            None
        );
        assert_eq!(k("interfaces/opt2", "<opt2></opt2>").expect("ok"), None);
        assert_eq!(k("interfaces/opt2", "<opt3/>").expect("ok"), None);
        assert_eq!(k("vlans", "<vlans/>").expect("ok"), None);
        for (x, b) in [
            ("interfaces/wan", "<wan/>"),
            ("interfaces/lan", "<lan/>"),
            ("interfaces/opt1", "<opt1/>"),
        ] {
            assert!(k(x, b).is_err(), "{x} must not be deletable");
            assert!(merge_sections(FIXTURE, &[sec(x, b)]).is_err());
        }
        let dup = "<opnsense><interfaces><opt5/><opt5/></interfaces></opnsense>";
        assert!(merge_sections(dup, &[sec("interfaces/opt5", "<opt5/>")]).is_err());
        // Replacing with an empty-but-open element still replaces.
        let out =
            merge_sections(FIXTURE, &[sec("interfaces/opt9", "<opt9></opt9>")]).expect("merge");
        assert_eq!(out.changes[0].action, SectionAction::Replaced);
    }

    #[test]
    fn renderer_wrapper_with_uuid_attributes_replaces_only_vop_rules() {
        // Shape rendered by vop_opnsense::config_xml::firewall.
        let filter = "<filter>\n  <rule uuid=\"0f6c1d3e-0000-5000-8000-000000000001\">\n    <type>block</type>\n    <interface>lan</interface>\n    <floating>yes</floating>\n    <descr>vop:admin:block</descr>\n  </rule>\n  <rule uuid=\"0f6c1d3e-0000-5000-8000-000000000002\">\n    <type>pass</type>\n    <floating>yes</floating>\n    <descr>vop:infra:dns:lan</descr>\n  </rule>\n</filter>";
        let nat = "<nat>\n  <rule uuid=\"0f6c1d3e-0000-5000-8000-000000000003\">\n    <target>127.0.0.1</target>\n    <descr>vop:rdr:http</descr>\n  </rule>\n</nat>";
        let out = merge_sections(FIXTURE, &[sec("filter/rule", filter), sec("nat/rule", nat)])
            .expect("merge");
        let root = parse_root(&out.xml).expect("parse");
        let descrs: Vec<String> = root
            .child("filter")
            .expect("filter")
            .children_named("rule")
            .filter_map(|r| r.child_text("descr"))
            .collect();
        let vop: Vec<&String> = descrs.iter().filter(|d| d.starts_with("vop:")).collect();
        assert_eq!(vop, ["vop:admin:block", "vop:infra:dns:lan"]);
        assert!(
            descrs.iter().any(|d| d == "Default allow LAN to any rule"),
            "user rules preserved"
        );
        assert!(
            out.xml
                .contains("uuid=\"0f6c1d3e-0000-5000-8000-000000000002\"")
        );
        let nat_descrs: Vec<String> = root
            .child("nat")
            .expect("nat")
            .children_named("rule")
            .filter_map(|r| r.child_text("descr"))
            .collect();
        assert!(nat_descrs.contains(&"vop:rdr:http".to_owned()));
    }

    #[test]
    fn routing_sections_merge_only_vop_items() {
        let doc = "<?xml version=\"1.0\"?>\n<opnsense>\n  <gateways>\n    <gateway_item uuid=\"u1\">\n      <name>ISP2</name>\n      <descr>operator backup line</descr>\n    </gateway_item>\n    <gateway_item uuid=\"u2\">\n      <name>WAN_GW4</name>\n      <descr>vop:gw:WAN_GW4</descr>\n    </gateway_item>\n  </gateways>\n  <staticroutes version=\"1.0.0\">\n    <route uuid=\"r1\">\n      <network>10.99.0.0/16</network>\n      <descr>operator lab</descr>\n    </route>\n  </staticroutes>\n  <ppps>\n    <ppp>\n      <if>pppoe1</if>\n      <descr>operator modem</descr>\n    </ppp>\n    <ppp>\n      <if>pppoe0</if>\n      <descr>vop:wan-pppoe</descr>\n    </ppp>\n  </ppps>\n</opnsense>\n";
        // Shapes rendered by vop_opnsense::config_xml::interfaces.
        let gateways = "<gateways>\n  <gateway_item uuid=\"u3\">\n    <name>VOP_LAN_GW1</name>\n    <descr>vop:gw:VOP_LAN_GW1</descr>\n  </gateway_item>\n</gateways>";
        let routes = "<staticroutes version=\"1.0.0\">\n  <route uuid=\"r2\">\n    <network>10.20.0.0/16</network>\n    <gateway>VOP_LAN_GW1</gateway>\n    <descr>vop:route:lan:lab</descr>\n  </route>\n</staticroutes>";
        let out = merge_sections(
            doc,
            &[
                sec("gateways", gateways),
                sec("staticroutes", routes),
                sec("ppps", "<ppps/>"),
            ],
        )
        .expect("merge");
        let root = parse_root(&out.xml).expect("parse");
        let names = |wrapper: &str, item: &str| -> Vec<String> {
            root.child(wrapper)
                .expect(wrapper)
                .children_named(item)
                .filter_map(|e| e.child_text("descr"))
                .collect()
        };
        // Replaced at the position of the first old vop: item.
        assert_eq!(
            names("gateways", "gateway_item"),
            ["operator backup line", "vop:gw:VOP_LAN_GW1"]
        );
        assert_eq!(
            names("staticroutes", "route"),
            ["vop:route:lan:lab", "operator lab"]
        );
        assert_eq!(names("ppps", "ppp"), ["operator modem"]);
        assert!(
            out.xml.contains("<staticroutes version=\"1.0.0\">"),
            "wrapper attributes kept"
        );
        assert_eq!(
            out.changes[0].action,
            SectionAction::ItemsMerged {
                removed: 1,
                inserted: 1,
                settings: 0
            }
        );
        assert_eq!(
            out.changes[2].action,
            SectionAction::ItemsMerged {
                removed: 1,
                inserted: 0,
                settings: 0
            }
        );
        // An item without the vop: key is refused (it would be unowned).
        let bad = "<gateways><gateway_item><descr>mine</descr></gateway_item></gateways>";
        assert!(merge_sections(doc, &[sec("gateways", bad)]).is_err());
        // Missing wrappers are created.
        let minimal = "<opnsense>\n</opnsense>\n";
        let out = merge_sections(
            minimal,
            &[sec(
                "ppps",
                "<ppps><ppp><descr>vop:wan-pppoe</descr></ppp></ppps>",
            )],
        )
        .expect("merge");
        assert!(
            out.xml.contains("<ppps>") && out.xml.contains("vop:wan-pppoe"),
            "{}",
            out.xml
        );
        for x in ["gateways", "staticroutes", "ppps"] {
            assert!(matches!(merge_mode(x), MergeMode::Items(_)), "{x}");
        }
    }

    #[test]
    fn root_ca_items_keep_operator_cas() {
        let ca = |g: u32, prv: bool| {
            format!(
                "<ca>\n  <refid>vopica{g}</refid>\n  <descr>vop:inspection-ca:gen{g}</descr>\n  <crt>Y2VydA==</crt>{}\n</ca>",
                if prv { "\n  <prv>a2V5</prv>" } else { "" }
            )
        };
        let out = merge_root_items(
            FIXTURE,
            "ca",
            &INSPECTION_CA_ITEMS,
            &[ca(1, true), ca(2, false)],
        )
        .expect("merge");
        let root = parse_root(&out.xml).expect("parse");
        let descrs: Vec<String> = root
            .children_named("ca")
            .filter_map(|c| c.child_text("descr"))
            .collect();
        assert_eq!(
            descrs,
            [
                "vop:inspection-ca:gen1",
                "vop:inspection-ca:gen2",
                "vOPNsense mgmt CA"
            ]
        );
        assert_eq!(
            out.changes[0].action,
            SectionAction::ItemsMerged {
                removed: 0,
                inserted: 2,
                settings: 0
            }
        );
        // Replacing: the key goes, generation 1 goes, the operator CA stays.
        let out2 =
            merge_root_items(&out.xml, "ca", &INSPECTION_CA_ITEMS, &[ca(2, false)]).expect("merge");
        let root = parse_root(&out2.xml).expect("parse");
        let descrs: Vec<String> = root
            .children_named("ca")
            .filter_map(|c| c.child_text("descr"))
            .collect();
        assert_eq!(descrs, ["vop:inspection-ca:gen2", "vOPNsense mgmt CA"]);
        assert!(!out2.xml.contains("<prv>a2V5</prv>"));
        // Removing everything.
        let out3 = merge_root_items(&out2.xml, "ca", &INSPECTION_CA_ITEMS, &[]).expect("merge");
        assert!(!out3.xml.contains("vop:inspection-ca"));
        assert!(out3.xml.contains("vOPNsense mgmt CA"));
        // Every item needs the inspection CA key; a generic vop: descr is not enough.
        let foreign = "<ca><refid>x</refid><descr>vop:other</descr></ca>".to_owned();
        assert!(merge_root_items(FIXTURE, "ca", &INSPECTION_CA_ITEMS, &[foreign]).is_err());
        assert!(merge_root_items("<nope/>", "ca", &INSPECTION_CA_ITEMS, &[]).is_err());
        assert_eq!(ItemKey::InspectionCaDescr.field(), "descr");
        assert_eq!(INSPECTION_CA_ITEMS.wrapper_name(), ROOT);
    }

    #[test]
    fn strips_ca_keys_by_scope() {
        let doc = "<opnsense>\n  <ca>\n    <descr>vop:inspection-ca:gen1</descr>\n    <prv>a2V5</prv>\n  </ca>\n  <ca>\n    <descr>operator CA</descr>\n    <prv>b3A=</prv>\n  </ca>\n  <cert>\n    <prv>Y2VydA==</prv>\n  </cert>\n</opnsense>\n";
        let (only, n) = strip_ca_keys(doc, CaKeyScope::Inspection).expect("strip");
        assert_eq!(n, 1);
        assert!(!only.contains("a2V5") && only.contains("b3A=") && only.contains("Y2VydA=="));
        assert!(!only.contains("\n\n"), "no blank line left: {only}");
        let (all, n) = strip_ca_keys(doc, CaKeyScope::All).expect("strip");
        assert_eq!(n, 2);
        assert!(
            !all.contains("b3A=") && all.contains("Y2VydA=="),
            "certificates keep their keys"
        );
        let (same, n) = strip_ca_keys(&all, CaKeyScope::All).expect("strip");
        assert_eq!((same.as_str(), n), (all.as_str(), 0));
        assert!(strip_ca_keys("<x/>", CaKeyScope::All).is_err());
    }
}
