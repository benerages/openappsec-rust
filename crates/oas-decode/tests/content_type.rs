use oas_decode::{Budget, ContentType, ContentTypeHeader, LimitKind, Limits};

fn parse(value: &[u8]) -> Result<ContentTypeHeader, LimitKind> {
    ContentTypeHeader::parse(value, &mut Budget::new(Limits::default()))
}

#[test]
fn the_kind_comes_from_the_media_type() {
    for (value, kind) in [
        // The table and the examples in `docs/behaviour/header.md` and `detect.md`.
        ("application/json", ContentType::Json),
        ("application/json;x", ContentType::Json),
        ("text/json", ContentType::Json),
        ("application/vnd.api+json", ContentType::Unknown),
        ("image/svg+xml", ContentType::Xml),
        ("text/XML", ContentType::Xml),
        ("application/graphql", ContentType::GraphQl),
        ("application/graphql-x", ContentType::GraphQl),
        ("text/html", ContentType::Html),
        ("multipart/form-data", ContentType::Multipart),
        ("application/x-www-form-urlencoded", ContentType::UrlEncoded),
        ("application/vnd.ms-sync.wbxml", ContentType::Wbxml),
        ("json", ContentType::Unknown),
        ("text/plain", ContentType::Unknown),
        ("application/json-patch+xml", ContentType::Xml),
        // The first row that fits counts.
        ("a+xml", ContentType::Xml),
        ("xml", ContentType::Unknown),
        ("a+xml+b", ContentType::Unknown),
        ("a+b+XML", ContentType::Xml),
        ("application/json/xml", ContentType::Xml),
        ("text/html/json", ContentType::Json),
        ("text/xml ", ContentType::Unknown),
        ("text/xmlx", ContentType::Unknown),
        ("text/jsonx", ContentType::Unknown),
        // A prefix, in any case.
        ("Application/JSONx", ContentType::Json),
        ("MULTIPART/form-data ", ContentType::Multipart),
        ("xtext/html", ContentType::Unknown),
        // It ends at the first NUL.
        ("text/xml\0/html", ContentType::Xml),
        ("text/ht\0ml", ContentType::Unknown),
        ("a\0/json", ContentType::Unknown),
        ("", ContentType::Unknown),
    ] {
        assert_eq!(ContentType::detect(value.as_bytes()), kind, "{value:?}");
    }
}

#[test]
fn the_boundary_is_the_last_parameter_with_this_name() {
    for (value, kind, boundary) in [
        (
            &b"multipart/form-data; boundary=x; BOUNDARY=\"a+b\""[..],
            ContentType::Multipart,
            Some(&b"a+b"[..]),
        ),
        (
            b"multipart/form-data; boundary=a%2B%41%",
            ContentType::Multipart,
            Some(b"a+A%"),
        ),
        (
            b"multipart/form-data; boundary=\"a;b\"",
            ContentType::Multipart,
            Some(b"a;b"),
        ),
        // An empty one is the same as none, and it counts if it is the last.
        (
            b"multipart/form-data; boundary=",
            ContentType::Multipart,
            None,
        ),
        (
            b"multipart/form-data; boundary=x; boundary",
            ContentType::Multipart,
            None,
        ),
        (
            b"multipart/form-data; boundary =x",
            ContentType::Multipart,
            None,
        ),
        (b"multipart/form-data", ContentType::Multipart, None),
        // The first field is the media type, whatever its value.
        (b"boundary=x", ContentType::Unknown, None),
        (b"text/html=x; a", ContentType::Html, None),
        (b"; boundary=x", ContentType::Unknown, Some(b"x")),
        // The caller uses it only for multipart.
        (b"text/html; boundary=x", ContentType::Html, Some(b"x")),
        (b" text%2Fhtml", ContentType::Html, None),
        (b"", ContentType::Unknown, None),
    ] {
        let boundary = boundary.map(<[u8]>::to_vec);
        assert_eq!(
            parse(value),
            Ok(ContentTypeHeader { kind, boundary }),
            "{}",
            value.escape_ascii()
        );
    }
}

/// Only `work_bytes` is charged. The header is no body and reports no field, so the limits for
/// these do not apply. `depth` and `layers` are for nested data.
#[test]
fn every_limit_ends_with_incomplete() {
    let value = b"text/html; boundary=x";
    let length = u64::try_from(value.len()).unwrap();
    let nothing = Limits {
        body_bytes: 0,
        depth: 0,
        fields: 0,
        layers: 0,
        output_bytes: 0,
        ratio: 0,
        work_bytes: length,
    };
    let mut budget = Budget::new(nothing);
    assert!(ContentTypeHeader::parse(value, &mut budget).is_ok());
    for work_bytes in 0..length {
        let mut budget = Budget::new(Limits {
            work_bytes,
            ..Limits::default()
        });
        assert_eq!(
            ContentTypeHeader::parse(value, &mut budget),
            Err(LimitKind::Work)
        );
    }
}
