//! Detection operators (@detectSQLi, @detectXSS).
//!
//! These use our pure Rust libinjection implementation, on the request's
//! bytes as ModSecurity hands them to libinjection: the stand-in of a byte
//! of an invalid sequence is read back as that byte (`0xA0` is whitespace
//! to libinjection; its stand-in's UTF-8 is not).

use super::traits::{Operator, OperatorResult};
use crate::libinjection;

/// SQL injection detection operator (@detectSQLi).
pub struct DetectSqliOperator;

impl Operator for DetectSqliOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let result = libinjection::sqli::detect_sqli_bytes(&crate::bytes::request_bytes(value));
        if result.is_injection {
            OperatorResult::matched(result.fingerprint.unwrap_or_default())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "detectSQLi"
    }
}

/// XSS detection operator (@detectXSS).
pub struct DetectXssOperator;

impl Operator for DetectXssOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // libinjection has no XSS fingerprint; ModSecurity reports the whole
        // input as the match (`detect_xss.cc` stores it as TX.0).
        if libinjection::xss::is_xss_bytes(&crate::bytes::request_bytes(value)) {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "detectXSS"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A byte of an invalid sequence reaches libinjection as itself:
    /// `1 0xA0 and 0xA0 1=1 0xA0 --` is SQL injection, as under ModSecurity.
    #[test]
    fn detect_sqli_sees_request_bytes() {
        let value = crate::bytes::text(b"1\xa0and\xa01=1\xa0--");
        assert!(DetectSqliOperator.execute(&value).matched);
    }
}
