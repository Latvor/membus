//! Local output choices. The HTTP peer always returns base64 records.
use crate::{
    decode,
    transport::{Failure, Result},
};
use serde_json::Value;

#[derive(Debug, Default)]
pub struct Projection {
    pub decode_keys: bool,
    pointer: Option<String>,
}

impl Projection {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut args = args.iter().map(String::as_str);
        let mut decode_keys = false;
        let mut decode_json = false;
        let mut select = None;
        while let Some(arg) = args.next() {
            match arg {
                "--decode-keys" | "--utf8-keys" if !decode_keys => decode_keys = true,
                "--decode-json" if !decode_json => decode_json = true,
                "--select" if select.is_none() => {
                    let path = args
                        .next()
                        .ok_or_else(|| Failure::input("invalid_select"))?;
                    select = Some(pointer(path)?);
                }
                _ => return Err(Failure::input("usage")),
            }
        }
        Ok(Self {
            decode_keys,
            pointer: select.or_else(|| decode_json.then(String::new)),
        })
    }

    // The typed hit/page has already established the envelope and key bounds.
    // Validate each base64 value exactly once, even on the default path.
    pub fn render(&self, mut result: Value) -> Result<Value> {
        if let Some(Value::Array(records)) = result.get_mut("records") {
            for record in records {
                self.render_value(&mut record["value"])?;
            }
        } else {
            self.render_value(&mut result["value"])?;
        }
        if self.pointer.is_some() {
            result["projection"] = "records-json/1".into();
        }
        Ok(result)
    }

    fn render_value(&self, value: &mut Value) -> Result<()> {
        let encoded = value.as_str().ok_or_else(Failure::protocol)?;
        let bytes = decode(encoded).map_err(|_| Failure::protocol())?;
        if let Some(pointer) = &self.pointer {
            let text = std::str::from_utf8(&bytes).map_err(|_| failure("invalid_utf8"))?;
            let mut document: Value =
                serde_json::from_str(text).map_err(|_| failure("invalid_json"))?;
            *value = document
                .pointer_mut(pointer)
                .ok_or_else(|| failure("missing_select"))?
                .take();
        }
        Ok(())
    }
}

fn failure(reason: &str) -> Failure {
    Failure {
        kind: "projection",
        status: Some(200),
        error: Some(reason.into()),
        outcome: None,
    }
}

// Compile the dotted shorthand once per invocation. JSON Pointer also
// addresses empty keys and keys containing dots, slashes or tildes.
fn pointer(path: &str) -> Result<String> {
    let invalid = || Failure::input("invalid_select");
    if path.starts_with('/') {
        let mut bytes = path.bytes();
        while let Some(b) = bytes.next() {
            if b == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
                return Err(invalid());
            }
        }
        return Ok(path.into());
    }
    if path.starts_with("--") {
        return Err(invalid());
    }
    let mut result = String::new();
    for part in path.strip_prefix('.').unwrap_or(path).split('.') {
        if part.is_empty() {
            return Err(invalid());
        }
        result.push('/');
        result.push_str(&part.replace('~', "~0").replace('/', "~1"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::json;

    fn options(args: &[&str]) -> Result<Projection> {
        Projection::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    fn render(args: &[&str], bytes: &[u8]) -> Result<Value> {
        let mut value = Value::String(STANDARD.encode(bytes));
        options(args)?.render_value(&mut value)?;
        Ok(value)
    }

    #[test]
    fn default_keeps_binary_and_decode_accepts_any_json_type() {
        assert_eq!(render(&[], &[255]).unwrap(), "/w==");
        for value in [
            json!(null),
            json!(false),
            json!(u64::MAX),
            json!(-1.25),
            json!("雪"),
            json!([1, 2]),
            json!({"key":true}),
        ] {
            let bytes = serde_json::to_vec(&value).unwrap();
            assert_eq!(render(&["--decode-json"], &bytes).unwrap(), value);
        }
    }

    #[test]
    fn pointers_and_dotted_paths_select_data_without_coercion() {
        let bytes = br#"{"list":[null,{"a/b~":false}],"a.b":{"":0},"0":"zero"}"#;
        for path in ["list.1.a/b~", ".list.1.a/b~", "/list/1/a~1b~0"] {
            assert_eq!(render(&["--select", path], bytes).unwrap(), false);
        }
        assert_eq!(render(&["--select", "/a.b/"], bytes).unwrap(), 0);
        assert_eq!(render(&["--select", "0"], bytes).unwrap(), "zero");
        assert!(render(&["--select", "list.0"], bytes).unwrap().is_null());
        for path in ["absent", "list.2", "list.01", "/list/-", "list.0.key"] {
            let err = render(&["--select", path], bytes).unwrap_err();
            assert_eq!(err.error.as_deref(), Some("missing_select"));
        }
    }

    #[test]
    fn malformed_or_duplicate_options_are_input_errors() {
        for args in [
            &["--select"][..],
            &["--select", ""],
            &["--select", "."],
            &["--select", "a..b"],
            &["--select", "a."],
            &["--select", "/a~"],
            &["--select", "/a~2b"],
            &["--select", "--decode-json"],
            &["--decode-keys", "--decode-keys"],
            &["--utf8-keys", "--decode-keys"],
            &["--decode-json", "--decode-json"],
            &["--select", "a", "--select", "b"],
            &["--unknown"],
            &["extra"],
        ] {
            assert_eq!(options(args).unwrap_err().kind, "input", "{args:?}");
        }
    }

    #[test]
    fn bad_payloads_have_distinct_errors() {
        for (data, reason) in [
            (&[0xff][..], "invalid_utf8"),
            (b"plain text", "invalid_json"),
            (b"{} trailing", "invalid_json"),
            (b"", "invalid_json"),
            (b"{}", "missing_select"),
        ] {
            let error = render(&["--select", "key"], data).unwrap_err();
            assert_eq!(error.kind, "projection");
            assert_eq!(error.error.as_deref(), Some(reason));
        }
    }
}
