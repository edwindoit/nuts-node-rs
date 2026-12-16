use super::{Descriptor, invalid, only};
use nuts_core::{Result, field};
use serde_json::Value;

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
    pub fn required(&self) -> bool {
        self.min > 0
    }
    /// Each satisfying branch returns a bitset of descriptors. A nested
    /// branch counts once irrespective of the number of credentials in it.
    pub fn select(&self, available: u64) -> Option<u64> {
        let mut selected = 0;
        let mut count = 0;
        let mut combine = |mask: u64| {
            if count < self.max && mask != 0 {
                count += 1;
                selected |= mask
            }
        };
        match &self.group {
            Group::Members(ids) => {
                for i in ids {
                    combine(available & (1 << i))
                }
            }
            Group::Nested(children) => {
                for child in children {
                    if let Some(mask) = child.select(available) {
                        combine(mask)
                    }
                }
            }
        }
        (count >= self.min).then_some(selected)
    }
}
