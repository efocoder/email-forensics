use email_forensics::{format_email, format_header_value, safe_attachment_name};
use sha2::{Digest, Sha256};

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn dkim_tags_are_separated_and_order_is_preserved() {
    let input = b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=dk2025; h=from:to; bh=BODY; b=SIGNATURE\n\nbody\n";
    let formatted = format_email(input).unwrap();
    assert_eq!(
        text(&formatted.output),
        "DKIM-Signature:\n    v=1;\n    a=rsa-sha256;\n    c=relaxed/relaxed;\n    d=example.com;\n    s=dk2025;\n    h=from:to;\n    bh=BODY;\n    b=SIGNATURE\n\nbody\n"
    );
    assert_eq!(
        formatted.source_sha256,
        format!("{:x}", Sha256::digest(input))
    );
}

#[test]
fn auth_mechanisms_keep_properties_together() {
    let input = b"Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.com; dkim=fail header.d=example.com; dmarc=fail header.from=example.com; arc=none\n\n";
    let f = format_email(input).unwrap();
    assert_eq!(
        text(&f.output),
        "Authentication-Results:\n    mx.example.org;\n    spf=pass smtp.mailfrom=example.com;\n    dkim=fail header.d=example.com;\n    dmarc=fail header.from=example.com;\n    arc=none\n\n"
    );
}

#[test]
fn quoted_comment_and_escaped_semicolons_are_not_delimiters() {
    let v =
        "attachment; filename=\"invoice;December.pdf\"; note=(keep; together); x=one\\;two; y=3";
    let formatted = format_header_value("Content-Disposition", v.as_bytes()).unwrap();
    assert_eq!(
        formatted,
        "    attachment;\n    filename=\"invoice;December.pdf\";\n    note=(keep; together);\n    x=one\\;two;\n    y=3"
    );
}

#[test]
fn ambiguous_url_semicolon_malformed_and_unstructured_headers_stay_raw() {
    for (name, value) in [
        ("X-Report", "url=https://example.org/a;b; score=2"),
        ("DKIM-Signature", "v=1; a=\"unterminated; b=x"),
        ("Subject", "payment; urgent"),
        ("X-Plain", "ordinary text; still not key-value"),
    ] {
        assert!(
            format_header_value(name, value.as_bytes()).is_none(),
            "{name}: {value}"
        );
    }
    assert!(format_header_value("DKIM-Signature", b"v=1").is_none());
}

#[test]
fn ambiguous_known_headers_are_retained_with_observations() {
    let input = b"DKIM-Signature: v=1; a=\"unterminated; b=rsa\nContent-Type: text/plain; note=https://example.invalid/a;b; charset=UTF-8\n\nbody";
    let f = format_email(input).unwrap();
    assert_eq!(f.output, input);
    assert_eq!(f.observations.len(), 2);
    assert!(
        f.observations
            .iter()
            .all(|o| o.code == "structured-header-ambiguous")
    );
}

#[test]
fn folded_headers_and_crlf_are_preserved_except_structured_breaks() {
    let input = b"Received-SPF: pass (mx.example.org: domain of example.com)\r\n\tclient-ip=192.0.2.1;\r\n\thelo=mx.example.org\r\n\r\nbody";
    let f = format_email(input).unwrap();
    assert_eq!(
        text(&f.output),
        "Received-SPF:\r\n    pass (mx.example.org: domain of example.com) client-ip=192.0.2.1;\r\n    helo=mx.example.org\r\n\r\nbody"
    );
}

#[test]
fn nested_mime_headers_are_formatted_and_boundary_and_payload_are_unchanged() {
    let input = b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XYZ\r\n\r\npreamble\r\n--XYZ\r\nContent-Type: application/octet-stream; name=\"a;b.bin\"\r\nContent-Disposition: attachment; filename=\"a;b.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAECAwQ=\r\n--XYZ--\r\nepilogue";
    let f = format_email(input).unwrap();
    let output = text(&f.output);
    assert!(output.contains("Content-Type:\r\n    multipart/mixed;\r\n    boundary=XYZ"));
    assert!(output.contains("Content-Disposition:\r\n    attachment;\r\n    filename=\"a;b.bin\""));
    assert!(output.contains("--XYZ\r\n"));
    assert!(output.contains("\r\n\r\nAAECAwQ=\r\n--XYZ--"));
    assert_eq!(f.attachments.len(), 1);
    assert_eq!(f.attachments[0].decoded, [0, 1, 2, 3, 4]);
    assert_eq!(
        f.attachments[0].sha256,
        format!("{:x}", Sha256::digest([0, 1, 2, 3, 4]))
    );
    assert_eq!(f.source_sha256, format!("{:x}", Sha256::digest(input)));
    assert_eq!(
        f.output.iter().filter(|b| **b == b'A').count(),
        input.iter().filter(|b| **b == b'A').count()
    );
}

#[test]
fn malformed_multipart_boundaries_are_reported_without_repairing_source() {
    for (input, expected) in [
        (
            b"Content-Type: multipart/mixed; boundary=outer\n\n--outer\nContent-Type: text/plain\n\npart\n".as_slice(),
            "missing-mime-closing-delimiter",
        ),
        (
            b"Content-Type: multipart/mixed; boundary=outer\n\n--outer\ntext\n--wrong\ntext\n--outer--\n".as_slice(),
            "unexpected-mime-boundary-delimiter",
        ),
        (
            b"Content-Type: multipart/mixed\n\nbody\n".as_slice(),
            "malformed-mime-boundary-declaration",
        ),
    ] {
        let report = format_email(input).unwrap();
        let separator = input.windows(2).position(|w| w == b"\n\n").unwrap() + 2;
        assert!(report.output.ends_with(&input[separator..]));
        assert!(report.observations.iter().any(|item| item.code == expected));
        assert_eq!(report.source_sha256, format!("{:x}", Sha256::digest(input)));
    }
}

#[test]
fn boundary_matching_is_case_sensitive_and_payload_hash_excludes_delimiters() {
    let input = b"Content-Type: multipart/mixed; boundary=Case\n\n--case\nPreamble text\n--Case\nContent-Type: text/plain\n\n--case\ntext\n--Case\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=part.bin\nContent-Transfer-Encoding: base64\n\nAQID\n--Case--\n";
    let report = format_email(input).unwrap();
    assert_eq!(report.attachments.len(), 1);
    assert_eq!(report.attachments[0].decoded, [1, 2, 3]);
    assert_eq!(
        report.attachments[0].sha256,
        format!("{:x}", Sha256::digest([1, 2, 3]))
    );
    assert!(
        report
            .observations
            .iter()
            .any(|item| item.code == "unexpected-mime-boundary-delimiter")
    );
    assert_eq!(report.source_sha256, format!("{:x}", Sha256::digest(input)));
}

#[test]
fn embedded_message_and_mbox_messages_are_formatted_independently() {
    let embedded =
        b"Content-Type: message/rfc822\n\nDKIM-Signature: v=1; a=rsa; d=example.org\n\nbody";
    let f = format_email(embedded).unwrap();
    assert!(text(&f.output).contains("DKIM-Signature:\n    v=1;\n    a=rsa;\n    d=example.org"));

    let mbox = b"From one@example.org Mon Dec  1 09:00:00 2026\nSubject: one\nDKIM-Signature: v=1; a=rsa; d=example.org\n\nfirst\n\nFrom two@example.org Tue Dec  2 09:00:00 2026\nSubject: two\nAuthentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.org\n\nsecond\n";
    let f = format_email(mbox).unwrap();
    let output = text(&f.output);
    assert!(output.contains("DKIM-Signature:\n    v=1;\n    a=rsa;\n    d=example.org"));
    assert!(output.contains(
        "Authentication-Results:\n    mx.example.org;\n    spf=pass smtp.mailfrom=example.org"
    ));
    assert_eq!(output.matches("From one@example.org").count(), 1);
    assert_eq!(output.matches("From two@example.org").count(), 1);
}

#[test]
fn mbox_messages_with_same_boundary_identifier_have_independent_scopes() {
    let input = b"From one@example.org Mon Dec  1 09:00:00 2026\nContent-Type: multipart/mixed; boundary=reused\n\n--reused\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=one.bin\nContent-Transfer-Encoding: base64\n\nAQ==\n--reused--\n\nFrom two@example.org Tue Dec  2 09:00:00 2026\nContent-Type: multipart/mixed; boundary=reused\n\n--reused\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=two.bin\nContent-Transfer-Encoding: base64\n\nAg==\n--reused--\n";
    let report = format_email(input).unwrap();
    assert_eq!(report.attachments.len(), 2);
    assert_eq!(report.attachments[0].decoded, [1]);
    assert_eq!(report.attachments[1].decoded, [2]);
    assert_eq!(report.source_sha256, format!("{:x}", Sha256::digest(input)));
}

#[test]
fn nested_multipart_delimiter_positions_map_to_exact_structured_bytes() {
    let source=b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n--outer\r\nContent-Type: text/plain\r\n\r\nplain\r\n--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n--inner\r\nContent-Type: text/html\r\n\r\n<html>text</html>\r\n--inner--\r\n--outer--\r\n";
    let formatted = email_forensics::format_email(source).unwrap();
    for delimiter in &formatted.delimiters {
        assert_eq!(
            &formatted.output[delimiter.structured_start..delimiter.structured_end],
            &source[delimiter.start..delimiter.end]
        );
        assert_eq!(
            delimiter.closing,
            source[delimiter.end - 2..delimiter.end] == *b"--"
        );
    }
    assert_eq!(formatted.delimiters.len(), 5);
}

#[test]
fn suspicious_fixture_delimiter_structured_spans_are_exact() {
    let fixture = include_str!("../../email-forensics-ui/tests/e2e/fixtures/suspicious.eml");
    let source = fixture.replace("\n", "\r\n");
    let formatted = email_forensics::format_email(source.as_bytes()).unwrap();
    assert_eq!(formatted.delimiters.len(), 4);
    for delimiter in &formatted.delimiters {
        assert_eq!(
            &formatted.output[delimiter.structured_start..delimiter.structured_end],
            &source.as_bytes()[delimiter.start..delimiter.end]
        );
    }
    assert!(formatted.delimiters.last().unwrap().closing);
}

#[test]
fn emlx_byte_count_and_metadata_are_preserved() {
    let payload = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org\r\n\r\nbody\r\n";
    let mut input = format!("{}\n", payload.len()).into_bytes();
    input.extend_from_slice(payload);
    input.extend_from_slice(b"{\"metadata\":\"synthetic\"}\n");
    let f = format_email(&input).unwrap();
    assert!(
        f.output
            .starts_with(format!("{}\n", payload.len()).as_bytes())
    );
    assert!(
        text(&f.output)
            .contains("DKIM-Signature:\r\n    v=1;\r\n    a=rsa-sha256;\r\n    d=example.org")
    );
    assert!(f.output.ends_with(b"{\"metadata\":\"synthetic\"}\n"));
    assert_eq!(f.source_sha256, format!("{:x}", Sha256::digest(&input)));
}

#[test]
fn reliably_structured_custom_security_header_is_formatted() {
    let input = b"X-Security-Report: event=delivery; action=quarantine; score=3\n\nbody";
    let formatted = format_email(input).unwrap();
    assert_eq!(
        text(&formatted.output),
        "X-Security-Report:\n    event=delivery;\n    action=quarantine;\n    score=3\n\nbody"
    );
}

#[test]
fn attachment_names_are_reduced_to_safe_basenames() {
    assert_eq!(safe_attachment_name("../../CON", 3), "attachment-3");
    assert_eq!(safe_attachment_name("CON.txt", 4), "attachment-4");
    assert_eq!(
        safe_attachment_name("C:\\temp\\report.pdf", 0),
        "report.pdf"
    );
    assert_eq!(
        safe_attachment_name("folder/..\\report.pdf", 0),
        "report.pdf"
    );
    assert_eq!(safe_attachment_name("NUL.txt", 5), "attachment-5");
    assert_eq!(safe_attachment_name("", 6), "attachment-6");
    let long_unicode = format!("{}.txt", "é".repeat(200));
    let bounded = safe_attachment_name(&long_unicode, 7);
    assert!(bounded.len() <= 180);
    assert!(long_unicode.starts_with(&bounded));
}

#[test]
fn derivative_formatting_is_idempotent_and_keeps_encoded_words() {
    let input = b"Content-Disposition: attachment; filename=\"=?UTF-8?Q?invoice;December.pdf?=\"; size=7\nX-Security-Report: action=quarantine; url=https://example.invalid/a;b\n\nbody";
    let once = format_email(input).unwrap();
    let twice = format_email(&once.output).unwrap();
    assert_eq!(once.output, twice.output);
    let output = text(&once.output);
    assert!(output.contains("filename=\"=?UTF-8?Q?invoice;December.pdf?=\""));
    assert!(
        output.contains("X-Security-Report: action=quarantine; url=https://example.invalid/a;b")
    );
}

#[test]
fn standalone_structured_headers_without_final_newline_keep_end_state() {
    let input = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org";
    let f = format_email(input).unwrap();
    assert!(!f.output.ends_with(b"\n"));
    assert_eq!(format_email(&f.output).unwrap().output, f.output);
}

#[test]
fn very_long_signature_is_not_truncated_or_reordered() {
    let signature = "A".repeat(100_000);
    let input = format!("DKIM-Signature: v=1; a=rsa-sha256; b={signature}\n\n");
    let f = format_email(input.as_bytes()).unwrap();
    assert!(
        f.output
            .windows(signature.len())
            .any(|w| w == signature.as_bytes())
    );
    assert_eq!(f.output.len(), input.len() + 12);
}
