use email_forensics::investigation::Investigation;
use email_forensics::{md5_hex, sha256_hex};

#[test]
fn md5_hex_matches_standard_vectors() {
    for (input, expected) in [
        (b"".as_slice(), "d41d8cd98f00b204e9800998ecf8427e"),
        (b"a".as_slice(), "0cc175b9c0f1b6a831c399e269772661"),
        (b"abc".as_slice(), "900150983cd24fb0d6963f7d28e17f72"),
        (
            b"message digest".as_slice(),
            "f96b697d7cb7938d525a2f31aaf161d0",
        ),
    ] {
        assert_eq!(md5_hex(input), expected);
    }
}

#[test]
fn investigation_hashes_the_exact_original_evidence_bytes() {
    let source = b"Subject: Hash check\r\n\r\nbody\r\n".to_vec();
    let investigation =
        Investigation::examine("case", "evidence", "message.eml", source.clone()).unwrap();

    assert_eq!(investigation.metadata.md5, md5_hex(&source));
    assert_eq!(investigation.metadata.sha256, sha256_hex(&source));
}
