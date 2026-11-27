.PHONY: check lint test

check:
	python3 scripts/check_repo.py

lint:
	python3 scripts/check_repo.py
	cargo clippy --manifest-path spikes/Cargo.toml --all-targets -- -D warnings

test:
	python3 scripts/check_repo.py
	cargo test --manifest-path spikes/Cargo.toml --workspace --exclude spike-desktop-iced
	cargo check --manifest-path spikes/Cargo.toml -p spike-desktop-iced --all-targets
