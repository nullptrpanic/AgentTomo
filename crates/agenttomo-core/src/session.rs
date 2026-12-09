//! Cross-platform session identifier validation and constant-time secret comparison.

use uuid::Uuid;

/// Compare two strings without early exit on mismatched bytes.
pub fn constant_time_eq(actual: &str, expected: &str) -> bool {
    actual.len() == expected.len()
        && actual
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | std::hint::black_box(a ^ b))
            == 0
}

/// Validate a 32-character hexadecimal session or task identifier.
pub fn valid_session(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Generate a globally unique 32-char lowercase hex session identifier
/// (representing one logical conversation thread / group of tasks).
pub fn new_session_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Generate a globally unique 32-char lowercase hex task identifier
/// (representing one user turn / task within a session).
pub fn new_task_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Generate a globally unique step identifier (`step-<32hex>`) representing one
/// concrete LLM or Managed Agent request inside a task.
pub fn new_step_id() -> String {
    format!("step-{}", Uuid::new_v4().simple())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_checks_length_and_bytes() {
        assert!(constant_time_eq("secret-token", "secret-token"));
        assert!(!constant_time_eq("secret-token", "secret-tokeN"));
        assert!(!constant_time_eq("short", "longer"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn valid_session_requires_32_ascii_hex_chars() {
        assert!(valid_session("0123456789abcdefABCDEF0123456789"));
        assert!(!valid_session("0123456789abcdef"));
        assert!(!valid_session("0123456789abcdef0123456789abcdeg"));
        assert!(!valid_session("../0123456789abcdef0123456789abc"));
    }

    #[test]
    fn generated_session_task_and_step_ids_are_valid_distinct_and_unique() {
        let s1 = new_session_id();
        let s2 = new_session_id();
        let t1 = new_task_id();
        let st1 = new_step_id();
        let st2 = new_step_id();
        assert!(valid_session(&s1));
        assert!(valid_session(&t1));
        assert!(st1.starts_with("step-"));
        assert!(valid_session(st1.strip_prefix("step-").unwrap()));
        assert_ne!(s1, s2);
        assert_ne!(s1, t1);
        assert_ne!(t1, st1);
        assert_ne!(st1, st2);
    }
}
