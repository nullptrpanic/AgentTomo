//! Cross-platform session identifier validation and constant-time secret comparison.

/// Compare two strings without early exit on mismatched bytes.
pub fn constant_time_eq(actual: &str, expected: &str) -> bool {
    actual.len() == expected.len()
        && actual
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | std::hint::black_box(a ^ b))
            == 0
}

/// Validate a 32-character hexadecimal session identifier.
pub fn valid_session(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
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
}
