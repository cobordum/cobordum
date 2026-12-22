//! Encode the OTLP ExportTraceServiceRequest subset produced by turn_trace.
//! Field numbers are those of opentelemetry.proto.{trace,resource,common}.v1.
//! Nested messages use length-delimited protobuf fields. Fail before making
//! an HTTP request if required span fields or attribute values are invalid.
use cobordum_domain::error::{DomainError, DomainResult};
use protobuf::CodedOutputStream;
use serde_json::Value;
use std::io::{self, ErrorKind};

type Writer<'a> = CodedOutputStream<'a>;

fn message(write: impl FnOnce(&mut Writer<'_>) -> io::Result<()>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    {
        let mut writer = Writer::vec(&mut buf);
        write(&mut writer)?;
        writer.flush()?;
    }
    Ok(buf)
}

fn invalid() -> io::Error {
    io::Error::from(ErrorKind::InvalidData)
}

fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or_else(invalid)
}

fn id(v: &Value, len: usize) -> io::Result<Vec<u8>> {
    let value = hex::decode(text(v)?).map_err(|_| invalid())?;
    if value.len() != len || value.iter().all(|b| *b == 0) {
        return Err(invalid());
    }
    Ok(value)
}

fn attributes(writer: &mut Writer<'_>, field: u32, values: &Value) -> io::Result<()> {
    for attr in values.as_array().ok_or_else(invalid)? {
        let any = message(|w| {
            let value = &attr["value"];
            if let Some(s) = value["stringValue"].as_str() {
                w.write_string(1, s)?;
            } else {
                w.write_int64(3, text(&value["intValue"])?.parse().map_err(|_| invalid())?)?;
            }
            Ok(())
        })?;
        let kv = message(|w| {
            w.write_string(1, text(&attr["key"])?)?;
            w.write_bytes(2, &any)?;
            Ok(())
        })?;
        writer.write_bytes(field, &kv)?;
    }
    Ok(())
}

fn span(value: &Value) -> io::Result<Vec<u8>> {
    message(|w| {
        w.write_bytes(1, &id(&value["traceId"], 16)?)?;
        w.write_bytes(2, &id(&value["spanId"], 8)?)?;
        if let Some(parent) = value.get("parentSpanId") {
            w.write_bytes(4, &id(parent, 8)?)?;
        }
        w.write_string(5, text(&value["name"])?)?;
        w.write_int32(
            6,
            value["kind"]
                .as_i64()
                .and_then(|i| i32::try_from(i).ok())
                .ok_or_else(invalid)?,
        )?;
        w.write_fixed64(
            7,
            text(&value["startTimeUnixNano"])?
                .parse()
                .map_err(|_| invalid())?,
        )?;
        w.write_fixed64(
            8,
            text(&value["endTimeUnixNano"])?
                .parse()
                .map_err(|_| invalid())?,
        )?;
        attributes(w, 9, &value["attributes"])
    })
}

fn scope_spans(scope: &Value) -> io::Result<Vec<u8>> {
    message(|w| {
        let instrumentation = message(|scope_writer| {
            scope_writer.write_string(1, text(&scope["scope"]["name"])?)?;
            Ok(())
        })?;
        w.write_bytes(1, &instrumentation)?;
        for s in scope["spans"].as_array().ok_or_else(invalid)? {
            w.write_bytes(2, &span(s)?)?;
        }
        Ok(())
    })
}

pub(super) fn encode(payload: &Value) -> DomainResult<Vec<u8>> {
    message(|w| {
        for group in payload["resourceSpans"].as_array().ok_or_else(invalid)? {
            let resource_spans = message(|r| {
                let resource =
                    message(|resource| attributes(resource, 1, &group["resource"]["attributes"]))?;
                r.write_bytes(1, &resource)?;
                for scope in group["scopeSpans"].as_array().ok_or_else(invalid)? {
                    r.write_bytes(2, &scope_spans(scope)?)?;
                }
                Ok(())
            })?;
            w.write_bytes(1, &resource_spans)?;
        }
        Ok(())
    })
    .map_err(|_| DomainError::validation("invalid OTLP turn trace"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn trace_request_matches_otlp_wire_fields_and_rejects_bad_ids() {
        // Independent, byte-for-byte fixture for a ResourceSpans message with
        // string and integer attributes, a parent and two fixed64 timestamps.
        let mut payload = json!({"resourceSpans":[{
            "resource":{"attributes":[{"key":"a","value":{"stringValue":"b"}}]},
            "scopeSpans":[{"scope":{"name":"s"},"spans":[{
                "traceId":"000102030405060708090a0b0c0d0e0f",
                "spanId":"1011121314151617","parentSpanId":"18191a1b1c1d1e1f",
                "name":"t","kind":3,"startTimeUnixNano":"12345678","endTimeUnixNano":"12345679",
                "attributes":[{"key":"n","value":{"intValue":"42"}}]
            }]}]
        }]});
        let wire = concat!(
            "0a5b0a0a0a080a016112030a0162124d0a030a01731246",
            "0a10000102030405060708090a0b0c0d0e0f12081011121314151617",
            "220818191a1b1c1d1e1f2a01743003394e61bc0000000000414f61bc0000000000",
            "4a070a016e1202182a"
        );
        assert_eq!(hex::encode(encode(&payload).unwrap()), wire);
        for id in ["0000000000000000", "ab", "not hex"] {
            payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["spanId"] = json!(id);
            assert!(encode(&payload).is_err());
        }
    }
}
