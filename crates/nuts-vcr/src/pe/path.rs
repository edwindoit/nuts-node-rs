use super::invalid;
use nuts_core::{Error, Result, field};
use regex::{Regex, RegexBuilder};
use serde_json::Value;

#[derive(Clone, Debug)]
enum Step {
    Key(String),
    Index(usize),
    Any,
}
/// Compiled JSON paths. No recursive descent or expression evaluation.
#[derive(Clone, Debug)]
pub struct Path(Vec<Step>);
impl Path {
    pub fn parse(path: &str) -> Result<Self> {
        if path.len() > 1024 {
            return Err(invalid());
        }
        let mut rest = path.strip_prefix('$').ok_or_else(invalid)?;
        let mut steps = Vec::new();
        while !rest.is_empty() {
            if steps.len() >= 32 {
                return Err(invalid());
            }
            if let Some(after) = rest.strip_prefix('.') {
                let len = after.find(['.', '[']).unwrap_or(after.len());
                let (name, suffix) = after.split_at(len);
                if name.is_empty()
                    || name.bytes().any(|b| {
                        b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b']' | b'?' | b'$')
                    })
                {
                    return Err(invalid());
                }
                steps.push(if name == "*" {
                    Step::Any
                } else {
                    Step::Key(name.to_string())
                });
                rest = suffix;
            } else if let Some(after) = rest.strip_prefix('[') {
                let (expr, suffix) = after.split_once(']').ok_or_else(invalid)?;
                let step = if expr == "*" {
                    Step::Any
                } else if let Some(name) =
                    expr.strip_prefix('\'').and_then(|s| s.strip_suffix('\''))
                {
                    if name.contains(['\'', '\\']) || name.is_empty() {
                        return Err(invalid());
                    }
                    Step::Key(name.to_string())
                } else if expr.starts_with('"') {
                    Step::Key(serde_json::from_str::<String>(expr).map_err(|_| invalid())?)
                } else if expr.bytes().all(|c| c.is_ascii_digit()) {
                    Step::Index(expr.parse().map_err(|_| invalid())?)
                } else {
                    return Err(invalid());
                };
                steps.push(step);
                rest = suffix;
            } else {
                return Err(invalid());
            }
        }
        Ok(Self(steps))
    }
    pub fn find<'a>(&self, value: &'a Value) -> Option<&'a Value> {
        self.first(value, Some)
    }
    fn first<'a, T>(
        &self,
        value: &'a Value,
        mut f: impl FnMut(&'a Value) -> Option<T>,
    ) -> Option<T> {
        fn walk<'a, T>(
            steps: &[Step],
            value: &'a Value,
            f: &mut impl FnMut(&'a Value) -> Option<T>,
        ) -> Option<T> {
            let Some((head, tail)) = steps.split_first() else {
                return if value.is_null() { None } else { f(value) };
            };
            match head {
                Step::Key(key) => walk(tail, value.get(key)?, f),
                Step::Index(i) => walk(
                    tail,
                    if *i == 0 && !value.is_array() {
                        value
                    } else {
                        value.get(*i)?
                    },
                    f,
                ),
                Step::Any => match value {
                    Value::Array(a) => a.iter().find_map(|v| walk(tail, v, f)),
                    Value::Object(o) => o.values().find_map(|v| walk(tail, v, f)),
                    _ => None,
                },
            }
        }
        walk(&self.0, value, &mut f)
    }
}
#[derive(Clone)]
struct Filter {
    kind: String,
    constant: Option<Value>,
    choices: Option<Vec<Value>>,
    pattern: Option<Regex>,
}
pub(super) enum Found<'a> {
    Value(&'a Value),
    Capture(&'a str),
    Absent,
}
impl Found<'_> {
    pub fn value(&self) -> Value {
        match self {
            Self::Absent => Value::Null,
            Self::Value(v) => (*v).clone(),
            Self::Capture(s) => Value::from(*s),
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Value(v) => v.as_str(),
            Self::Capture(s) => Some(s),
            _ => None,
        }
    }
}
impl Filter {
    fn parse(filter: &Value) -> Result<Self> {
        let fields = filter.as_object().ok_or_else(invalid)?;
        if fields
            .keys()
            .any(|k| !matches!(k.as_str(), "type" | "const" | "enum" | "pattern"))
        {
            return Err(Error::invalid("unsupported presentation filter"));
        }
        let kind = field(filter, "type")?.to_owned();
        if !matches!(
            kind.as_str(),
            "string" | "number" | "boolean" | "integer" | "array" | "object"
        ) {
            return Err(invalid());
        }
        let constant = filter.get("const").cloned();
        let choices = filter
            .get("enum")
            .map(|v| {
                v.as_array()
                    .filter(|a| !a.is_empty() && a.len() <= 128)
                    .cloned()
                    .ok_or_else(invalid)
            })
            .transpose()?;
        let pattern = if filter.get("pattern").is_some() {
            let source = field(filter, "pattern")?;
            if kind != "string" || source.len() > 4096 {
                return Err(invalid());
            }
            let re = RegexBuilder::new(source)
                .size_limit(256 * 1024)
                .dfa_size_limit(256 * 1024)
                .build()
                .map_err(|_| invalid())?;
            if re.captures_len() > 2 {
                return Err(Error::invalid(
                    "multiple regex capture groups are unsupported",
                ));
            }
            Some(re)
        } else {
            None
        };
        Ok(Self {
            kind,
            constant,
            choices,
            pattern,
        })
    }
    fn evaluate<'a>(&self, v: &'a Value) -> Option<Found<'a>> {
        if self.kind != "array"
            && let Value::Array(a) = v
        {
            return a
                .iter()
                .any(|x| self.evaluate(x).is_some())
                .then_some(Found::Value(v));
        }
        let typed = match self.kind.as_str() {
            "string" => v.is_string(),
            "number" => v.is_number(),
            "integer" => v.is_i64() || v.is_u64(),
            "boolean" => v.is_boolean(),
            "array" => v.is_array(),
            "object" => v.is_object(),
            _ => false,
        };
        if !typed
            || self.constant.as_ref().is_some_and(|c| c != v)
            || self.choices.as_ref().is_some_and(|a| !a.contains(v))
        {
            return None;
        }
        if let Some(re) = &self.pattern {
            let s = v.as_str()?;
            let result = if re.captures_len() == 1 {
                re.find(s)?
            } else {
                re.captures(s)?.get(1)?
            };
            return Some(Found::Capture(result.as_str()));
        }
        Some(Found::Value(v))
    }
}
#[derive(Clone)]
pub(super) struct Field {
    pub id: Option<String>,
    paths: Vec<Path>,
    optional: bool,
    filter: Option<Filter>,
}
impl Field {
    pub fn parse(obj: &Value) -> Result<Self> {
        let keys = obj.as_object().ok_or_else(invalid)?;
        if keys.keys().any(|k| {
            !matches!(
                k.as_str(),
                "id" | "optional" | "path" | "purpose" | "name" | "intent_to_retain" | "filter"
            )
        }) {
            return Err(invalid());
        }
        let paths = obj["path"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= 16)
            .ok_or_else(invalid)?
            .iter()
            .map(|s| Path::parse(s.as_str().ok_or_else(invalid)?))
            .collect::<Result<_>>()?;
        Ok(Self {
            id: obj
                .get("id")
                .map(|_| field(obj, "id").map(String::from))
                .transpose()?,
            paths,
            optional: obj
                .get("optional")
                .map(|v| v.as_bool().ok_or_else(invalid))
                .transpose()?
                .unwrap_or(false),
            filter: obj.get("filter").map(Filter::parse).transpose()?,
        })
    }
    pub fn resolve<'a>(&self, doc: &'a Value) -> Option<Found<'a>> {
        let mut present = false;
        for path in &self.paths {
            if let Some(v) = path.first(doc, |val| {
                present = true;
                match &self.filter {
                    None => Some(Found::Value(val)),
                    Some(f) => f.evaluate(val),
                }
            }) {
                return Some(v);
            }
        }
        (self.optional && !present).then_some(Found::Absent)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn optional_is_not_a_filter_bypass() {
        let f=Field::parse(&json!({"path":["$.absent","$.credentialSubject[0]['a.b']"],"optional":true,"filter":{"type":"string","pattern":"^a-(\\d+)$"}})).unwrap();
        assert!(f.resolve(&json!({})).unwrap().value().is_null());
        assert!(
            f.resolve(&json!({"credentialSubject":{"a.b":"incorrect"}}))
                .is_none()
        );
        assert_eq!(
            f.resolve(&json!({"credentialSubject":{"a.b":"a-195"}}))
                .unwrap()
                .as_str(),
            Some("195")
        );
        assert!(Path::parse("$..unbounded").is_err());
    }
}
