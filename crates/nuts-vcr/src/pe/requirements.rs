use super::{Descriptor, invalid, only};
use nuts_core::{Result, field};
use serde_json::Value;

/// Descriptor order is observable in the VP and descriptor_map. A bitset
/// tracks membership while this stack buffer preserves first occurrence.
pub(super) struct Order {
    mask: u64,
    order: [u8; 64],
}
impl Order {
    pub fn new() -> Self {
        Self {
            mask: 0,
            order: [0; 64],
        }
    }
    pub fn entries(&self) -> &[u8] {
        &self.order[..self.mask.count_ones() as usize]
    }
    pub fn insert(&mut self, i: usize) {
        let bit = 1u64 << i;
        if self.mask & bit == 0 {
            self.order[self.mask.count_ones() as usize] = i as u8;
            self.mask |= bit;
        }
    }
    pub fn extend(&mut self, selection: &Order) {
        for &i in selection.entries() {
            self.insert(i as usize)
        }
    }
}

#[derive(Clone)]
pub(super) struct Requirement {
    group: Group,
    min: usize,
    max: usize,
}
#[derive(Clone)]
enum Group {
    Members(Vec<usize>),
    Nested(Vec<Requirement>),
}
impl Requirement {
    pub fn parse(
        v: &Value,
        descriptors: &[Descriptor],
        depth: u8,
        budget: &mut usize,
    ) -> Result<Self> {
        only(
            v,
            &[
                "name",
                "purpose",
                "rule",
                "count",
                "min",
                "max",
                "from",
                "from_nested",
            ],
        )?;
        *budget = budget.checked_sub(1).ok_or_else(invalid)?;
        if depth > 8 {
            return Err(invalid());
        }
        let (group, n) = match (v.get("from"), v.get("from_nested")) {
            (Some(Value::String(name)), None) if !name.is_empty() => {
                let d: Vec<_> = descriptors
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| d.groups.contains(name))
                    .map(|(i, _)| i)
                    .collect();
                let n = d.len();
                (Group::Members(d), n)
            }
            (None, Some(Value::Array(items))) => {
                let children = items
                    .iter()
                    .map(|item| Self::parse(item, descriptors, depth + 1, budget))
                    .collect::<Result<_>>()?;
                (Group::Nested(children), items.len())
            }
            _ => return Err(invalid()),
        };
        if n == 0 {
            return Err(invalid());
        }
        let num = |key: &str| {
            v.get(key)
                .map(|x| {
                    x.as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(invalid)
                })
                .transpose()
        };
        let (min, max) = match (field(v, "rule")?, num("count")?, num("min")?, num("max")?) {
            ("all", None, None, None) => (n, n),
            ("pick", Some(count), None, None) if count > 0 => (count, count),
            ("pick", None, min, max) => (min.unwrap_or(0), max.unwrap_or(n)),
            _ => return Err(invalid()),
        };
        if min > max || min > n || max == 0 {
            return Err(invalid());
        }
        Ok(Self { group, min, max })
    }
    /// Nested branches count once, irrespective of how many credentials
    /// they contribute. The tag processes branches in declaration order.
    pub fn select(&self, available: u64) -> Option<Order> {
        let mut selected = Order::new();
        let mut count = 0;
        match &self.group {
            Group::Members(ids) => {
                for &i in ids {
                    if count == self.max {
                        break;
                    }
                    if available & (1u64 << i) != 0 {
                        count += 1;
                        selected.insert(i);
                    }
                }
            }
            Group::Nested(children) => {
                for child in children {
                    if count == self.max {
                        break;
                    }
                    if let Some(selection) = child.select(available)
                        && !selection.entries().is_empty()
                    {
                        count += 1;
                        selected.extend(&selection)
                    }
                }
            }
        }
        (count >= self.min).then_some(selected)
    }
}
