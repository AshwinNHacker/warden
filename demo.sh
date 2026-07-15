#!/usr/bin/env bash
# Quick demo: builds Warden (if needed) and runs it against the included
# sample attack-chain log so you can see detections without setting up a
# real Linux box first.
set -euo pipefail
cd "$(dirname "$0")"

echo "==> Building warden (release)"
cargo build --release --quiet

echo
echo "==> Rules loaded:"
./target/release/warden rules list

echo
echo "==> Analyzing sample_logs/attack_chain.log"
rm -f demo.db
./target/release/warden analyze sample_logs/attack_chain.log --db demo.db

echo
echo "==> Stats from this run:"
./target/release/warden stats --db demo.db

echo
echo "Try live mode yourself:"
echo "  touch /tmp/live.log && ./target/release/warden watch /tmp/live.log --db /tmp/live.db"
echo "  # then, in another terminal: echo 'Jan  1 00:00:00 host sshd[1]: Failed password for invalid user x from 1.2.3.4 port 1 ssh2' >> /tmp/live.log"
