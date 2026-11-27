.PHONY: check lint test check-spikes lint-spikes test-spikes

check:
	python3 scripts/check_repo.py

lint:
	python3 scripts/check_repo.py
	cargo clippy --workspace --all-targets -- -D warnings

test:
	python3 scripts/check_repo.py
	cargo test --workspace

check-spikes:
	cargo check --manifest-path spikes/Cargo.toml -p spike-desktop-iced --all-targets

lint-spikes:
	cargo clippy --manifest-path spikes/Cargo.toml --all-targets -- -D warnings

test-spikes: check-spikes lint-spikes
