use ztlp_proto::agent::presence_retry::{
    attach_attestation_header, is_replayable_http_request, MAX_428_RETRY_BODY_BYTES,
};

#[test]
fn post_with_complete_small_json_body_is_replayable_on_428() {
    let body = br#"{"action":"approve","id":42}"#;
    let req = format!(
        "POST /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut full = req.into_bytes();
    full.extend_from_slice(body);

    assert!(
        is_replayable_http_request(&full),
        "complete POST with small Content-Length body must be replayable on HTTP 428"
    );

    let rewritten = attach_attestation_header(&full, "sig-wire-test")
        .expect("attach_attestation_header must succeed on bodied POST");
    assert!(
        rewritten.ends_with(body),
        "rewritten POST must preserve the exact body bytes"
    );
}

#[test]
fn put_and_patch_with_complete_bodies_are_replayable_on_428() {
    for method in ["PUT", "PATCH"] {
        let body = b"name=updated";
        let full = format!(
            "{method} /api/item/1 HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        assert!(
            is_replayable_http_request(full.as_bytes()),
            "{method} with complete small body must be replayable on 428"
        );
    }
}

#[test]
fn incomplete_oversized_chunked_pipelined_or_conflicting_cl_post_is_rejected() {
    // 1. Incomplete body (declared 20 bytes, only 5 present)
    let incomplete =
        b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 20\r\n\r\nhello";
    assert!(!is_replayable_http_request(incomplete));

    // 2. Pipelined trailing request after Content-Length body
    let pipelined = b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 2\r\n\r\nokGET /next HTTP/1.1\r\nHost: app.example.ztlp\r\n\r\n";
    assert!(!is_replayable_http_request(pipelined));

    // 3. Chunked Transfer-Encoding
    let chunked = b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
    assert!(!is_replayable_http_request(chunked));

    // 4. Conflicting duplicate Content-Length headers (smuggling guard)
    let dup_cl = b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nok";
    assert!(!is_replayable_http_request(dup_cl));

    // 5. Oversized body (> MAX_428_RETRY_BODY_BYTES)
    let over = MAX_428_RETRY_BODY_BYTES + 1;
    let mut big = format!(
        "POST /upload HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: {over}\r\n\r\n"
    )
    .into_bytes();
    big.resize(big.len() + over, b'a');
    assert!(!is_replayable_http_request(&big));
}
