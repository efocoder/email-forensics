# Synthetic formatter benchmark

The benchmark ran on Fedora Linux x86_64, Intel Core i7-11800H (11th generation),
Rust 1.100.0, Cargo 1.99.0, in release mode. `cargo bench --locked --bench
performance` uses only synthetic data and reports formatter time; no email file
is read. It is a local measurement, not a platform-wide guarantee.

| Case | Iterations | Observed total | Per iteration |
|---|---:|---:|---:|
| 1 MiB body | 5 | 6.305 ms | 1.261 ms |
| 5 MiB body | 5 | 30.932 ms | 6.186 ms |
| 10 MiB body | 5 | 63.802 ms | 12.760 ms |
| 1,000 ordinary headers | 20 | 4.507 ms | 225.369 µs |
| 1 MiB DKIM signature value | 5 | 51.191 ms | 10.238 ms |

GNU `time -v` around the already-built benchmark process reported 27,900 KiB
maximum resident set for the timed command. Re-run on the
actual workstation and target platform before making performance claims. The
core rejects inputs over 64 MiB, header blocks over 1 MiB, nesting over 12, and
attachments over 16 MiB each or 64 MiB total.
