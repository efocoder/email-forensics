.PHONY: test validate benchmark clean
test:
	cargo test --locked
	python3 scripts/lsp_smoke.py
validate: test
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
benchmark:
	python3 scripts/benchmark.py
clean:
	cargo clean
