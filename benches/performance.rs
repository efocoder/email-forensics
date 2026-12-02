use email_forensics::format_email;
use std::time::{Duration, Instant};

fn measure(label: &str, input: &[u8], iterations: usize) -> Duration {
    let start = Instant::now();
    for _ in 0..iterations {
        let result = format_email(input).expect("synthetic benchmark input should parse");
        std::hint::black_box(result.output);
    }
    let elapsed = start.elapsed();
    eprintln!(
        "{label}: {} bytes × {iterations} iterations = {:.3?} total, {:.3?}/iteration",
        input.len(),
        elapsed,
        elapsed / iterations as u32
    );
    elapsed
}

fn main() {
    for size in [1, 5, 10].map(|mb| mb * 1024 * 1024) {
        let mut input = b"From: analyst@example.org\r\nReceived: from mx.example.org; by relay.example.net\r\nSubject: synthetic benchmark\r\n\r\n".to_vec();
        input.resize(size, b'x');
        measure(
            &format!("body-{:.0}MiB", size as f64 / 1024.0 / 1024.0),
            &input,
            5,
        );
    }
    let mut headers = Vec::new();
    for i in 0..1000 {
        headers.extend_from_slice(format!("X-Header-{i}: ordinary value\r\n").as_bytes());
    }
    headers.extend_from_slice(b"\r\nbody\r\n");
    measure("1000-headers", &headers, 20);
    let signature = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; b={}\r\n\r\n",
        "A".repeat(1_000_000)
    );
    measure("1MiB-signature", signature.as_bytes(), 5);
}
