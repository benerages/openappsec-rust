use httparse::Header;
use oas_learnd::http::Headers;

#[test]
fn the_first_header_with_a_name_in_any_case_counts() {
    let list = [
        Header {
            name: "Host",
            value: b"example.com",
        },
        Header {
            name: "x-tenant-id",
            value: b"first",
        },
        Header {
            name: "X-Tenant-Id",
            value: b"second",
        },
    ];
    let headers = Headers(&list);
    assert_eq!(headers.get("X-Tenant-Id"), Some(b"first".as_slice()));
    assert_eq!(headers.get("HOST"), Some(b"example.com".as_slice()));
    assert_eq!(headers.get("X-Other"), None);
}
