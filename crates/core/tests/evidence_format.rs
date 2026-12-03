use email_forensics::{EvidenceFormat, detect_evidence_format};

#[test]
fn detects_only_framing_formats_supported_by_the_engine() {
    let message = b"From: a@example.test\r\nSubject: single\r\n\r\nbody\r\n";
    assert_eq!(
        detect_evidence_format(message),
        EvidenceFormat::InternetMessage
    );
    let mbox=b"From a@example.test Fri Nov 20 10:00:00 2026\nFrom: a@example.test\nSubject: one\n\nfirst\n\nFrom b@example.test Fri Nov 20 10:01:00 2026\nFrom: b@example.test\nSubject: two\n\nsecond\n";
    assert_eq!(detect_evidence_format(mbox), EvidenceFormat::Mbox);
    let emlx = format!("{}\n{}", message.len(), String::from_utf8_lossy(message));
    assert_eq!(
        detect_evidence_format(emlx.as_bytes()),
        EvidenceFormat::AppleMailEmlx
    );
}
