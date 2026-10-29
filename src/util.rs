//! Small helpers that keep the wire behaviour of the original Node.js server:
//! JavaScript-style string/number coercion of JSON values, wall-clock time
//! and ISO-8601 timestamps.

use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

/// `String(p_value)` for a JSON value.
pub fn js_to_string(p_value: &Value) -> String {
    match p_value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                let f = n.as_f64().unwrap_or(f64::NAN);
                if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e21 {
                    format!("{}", f as i128)
                } else {
                    f.to_string()
                }
            }
        }
        Value::String(s) => s.clone(),
        Value::Array(a) => {
            a.iter().map(|v| if v.is_null() { String::new() } else { js_to_string(v) }).collect::<Vec<_>>().join(",")
        }
        Value::Object(_) => "[object Object]".to_string(),
    }
}

/// `Number(p_value)`; a missing value is `None` (JavaScript's `undefined`, NaN).
pub fn js_number(p_value: Option<&Value>) -> f64 {
    match p_value {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                0.0
            } else {
                t.parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        Some(Value::Array(a)) => match a.len() {
            0 => 0.0,
            1 => js_number(Some(&a[0])),
            _ => f64::NAN,
        },
        Some(Value::Object(_)) => f64::NAN,
    }
}

/// `Number(p_value) || p_default`.
pub fn js_number_or(p_value: Option<&Value>, p_default: f64) -> f64 {
    let v = js_number(p_value);
    if v.is_nan() || v == 0.0 {
        p_default
    } else {
        v
    }
}

/// `parseInt(p_value, 10)`; `None` for NaN.
pub fn js_parse_int(p_value: Option<&Value>) -> Option<i64> {
    let text = match p_value? {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return Some(i);
            }
            let f = n.as_f64()?;
            if !f.is_finite() {
                return None;
            }
            return Some(f.trunc() as i64);
        }
        other => js_to_string(other),
    };
    let t = text.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    let v: i64 = digits[..end].parse().ok()?;
    Some(if neg { -v } else { v })
}

/// A unit/account name: a non-empty string or a finite number.
pub fn is_name(p_value: Option<&Value>) -> bool {
    match p_value {
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|f| f.is_finite()).unwrap_or(false),
        _ => false,
    }
}

/// `a === b` for JSON scalars (numbers compare by value).
pub fn js_strict_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Null, Value::Null) => true,
        _ => false,
    }
}

/// `p_value === true`.
pub fn is_true(p_value: Option<&Value>) -> bool {
    matches!(p_value, Some(Value::Bool(true)))
}

/// `Date.now()`.
pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// `new Date(p_ms).toISOString()`.
pub fn iso_time(p_ms: i64) -> String {
    let secs = p_ms.div_euclid(1000);
    let ms = p_ms.rem_euclid(1000);
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", y, m, d, sod / 3600, (sod % 3600) / 60, sod % 60, ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn coercions() {
        assert_eq!(js_to_string(&json!("u1")), "u1");
        assert_eq!(js_to_string(&json!(5)), "5");
        assert_eq!(js_to_string(&json!(5.0)), "5");
        assert_eq!(js_to_string(&json!(5.5)), "5.5");
        assert_eq!(js_parse_int(Some(&json!("40001abc"))), Some(40001));
        assert_eq!(js_parse_int(Some(&json!(12.9))), Some(12));
        assert_eq!(js_parse_int(Some(&json!("x"))), None);
        assert_eq!(js_parse_int(None), None);
        assert_eq!(js_number_or(Some(&json!(0)), 300.0), 300.0);
        assert_eq!(js_number_or(Some(&json!("60")), 300.0), 60.0);
        assert!(is_name(Some(&json!(3))));
        assert!(!is_name(Some(&json!(""))));
        assert!(js_strict_eq(&json!(1), &json!(1.0)));
    }

    #[test]
    fn iso() {
        assert_eq!(iso_time(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_time(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
    }
}
