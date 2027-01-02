//! The rule for JSON files that the program keeps.
//!
//! Each names its version, which is read before the rest. So a file of a newer
//! program is called that, and not damaged, and is never written back without the
//! parts that this program does not know. Files of the first release that have no
//! number count as version 1. The number only changes when an older program would
//! misunderstand the file, and every later program reads the older versions.

use serde::Serialize;
use serde::de::{DeserializeOwned, Error as _};
use serde_json::Value;

/// The usual name of the field with the version.
pub const VERSION: &str = "version";

/// A stored file cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum StoredError {
    /// It comes from a newer program.
    #[error("it was made by a newer version of this program")]
    TooNew,
    /// It has other contents.
    #[error("it is damaged: {0}")]
    Damaged(#[from] serde_json::Error),
}

/// Reads a file whose version is in the given field. `newest` is the highest one
/// that this program knows.
///
/// # Errors
/// Fails when the file is damaged or comes from a newer program.
pub fn read<T: DeserializeOwned>(data: &[u8], field: &str, newest: u32) -> Result<T, StoredError> {
    let value: Value = serde_json::from_slice(data)?;
    let version = match value.get(field) {
        None => 1,
        Some(version) => version
            .as_u64()
            .filter(|version| *version > 0)
            .ok_or_else(|| serde_json::Error::custom("the version is not a number"))?,
    };
    if version > u64::from(newest) {
        return Err(StoredError::TooNew);
    }
    // Not from the value: only the text tells where a mistake is.
    Ok(serde_json::from_slice(data)?)
}

/// Writes a value with its version, for types that have no such field themselves.
///
/// # Errors
/// Fails when the value is not a JSON object.
pub fn write<T: Serialize>(value: &T, version: u32) -> serde_json::Result<String> {
    #[derive(Serialize)]
    struct Versioned<'a, T> {
        version: u32,
        #[serde(flatten)]
        value: &'a T,
    }
    serde_json::to_string_pretty(&Versioned { version, value })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Record {
        number: u64,
    }

    fn record(text: &str) -> Result<Record, StoredError> {
        read(text.as_bytes(), VERSION, 2)
    }

    #[test]
    fn known_versions_are_read() {
        for text in [
            r#"{"number":7}"#,
            r#"{"version":1,"number":7}"#,
            r#"{"version":2,"number":7,"added later":true}"#,
        ] {
            assert_eq!(record(text).unwrap(), Record { number: 7 }, "{text}");
        }
    }

    #[test]
    fn file_of_a_newer_program_is_not_called_damaged() {
        // The rest may look different by then.
        let error = record(r#"{"version":3,"number":"seven"}"#).unwrap_err();
        assert!(matches!(error, StoredError::TooNew), "{error}");
    }

    #[test]
    fn anything_else_is_damaged() {
        for text in [
            "",
            "{",
            "[]",
            r#"{"version":2}"#,
            r#"{"version":0,"number":7}"#,
            r#"{"version":"2","number":7}"#,
        ] {
            let error = record(text).unwrap_err();
            assert!(matches!(error, StoredError::Damaged(_)), "{text}: {error}");
        }
    }

    #[test]
    fn written_file_has_its_version_and_is_read_again() {
        let text = write(&Record { number: 7 }, 2).unwrap();
        assert!(text.contains("\"version\": 2"), "{text}");
        assert_eq!(record(&text).unwrap(), Record { number: 7 });
    }
}
