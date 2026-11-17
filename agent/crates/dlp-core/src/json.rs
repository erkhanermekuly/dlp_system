//! Reading fields of the JSON the server sends: policies, orders and answers are kept as they came
//! (`serde_json::Value`), so a field a newer server adds is carried along, not lost.

use serde_json::Value;

/// A text field; "" when absent or not a string.
pub fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("")
}

pub fn text_or<'a>(value: &'a Value, field: &str, default: &'a str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or(default)
}

pub fn flag(value: &Value, field: &str) -> bool {
    value.get(field).and_then(Value::as_bool).unwrap_or(false)
}

pub fn number(value: &Value, field: &str) -> Option<i64> {
    value.get(field).and_then(Value::as_i64)
}

pub fn number_or(value: &Value, field: &str, default: i64) -> i64 {
    number(value, field).unwrap_or(default)
}

/// The members of an array field; empty when absent or not an array.
pub fn list<'a>(value: &'a Value, field: &str) -> &'a [Value] {
    value.get(field).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

/// The strings of an array field.
pub fn strings<'a>(value: &'a Value, field: &str) -> Vec<&'a str> {
    list(value, field).iter().filter_map(Value::as_str).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn missing_and_mistyped_fields_have_quiet_defaults() {
        let policy = json!({"channel": "file", "inspect_content": true, "version": 3, "exceptions": ["a", 1, "b"], "mode": 7});
        assert_eq!(text(&policy, "channel"), "file");
        assert_eq!(text(&policy, "mode"), "");
        assert_eq!(text_or(&policy, "location", "any"), "any");
        assert!(flag(&policy, "inspect_content"));
        assert!(!flag(&policy, "notify_user"));
        assert_eq!(number(&policy, "version"), Some(3));
        assert_eq!(number_or(&policy, "minimum_matches", 1), 1);
        assert_eq!(strings(&policy, "exceptions"), vec!["a", "b"]);
        assert!(list(&policy, "trusted_serials").is_empty());
    }
}
