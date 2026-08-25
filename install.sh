#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Minimalist unattended installer and builder for eBPF/XDP Bad Apple HD Telnet streamer.

set -euo pipefail

VIDEO_URL="https://dn720408.ca.archive.org/0/items/bad-apple-full-version-w-video-lyrics-in-romaji-translation-in-english/Bad%20Apple%21%21%20-%20Full%20Version%20w_video%20%5BLyrics%20in%20Romaji%2C%20Translation%20in%20English%5D.mp4"
VIDEO_FILE="badapple.mp4"
CHUNKS_BIN="chunks.bin"

echo "=== [1/5] Detecting environment and installing dependencies ==="
if [ "$(id -u)" -ne 0 ]; then
	SUDO="sudo"
else
	SUDO=""
fi

if command -v apt-get >/dev/null 2>&1; then
	$SUDO apt-get update -y
	$SUDO apt-get install -y --no-install-recommends \
		clang llvm libbpf-dev "linux-headers-$(uname -r)" \
		libelf-dev zlib1g-dev ffmpeg python3 python3-pip python3-opencv \
		iproute2 curl make gcc pkg-config
elif command -v dnf >/dev/null 2>&1; then
	$SUDO dnf install -y \
		clang llvm libbpf-devel kernel-devel \
		elfutils-libelf-devel zlib-devel ffmpeg python3 python3-opencv \
		iproute curl make gcc
elif command -v pacman >/dev/null 2>&1; then
	$SUDO pacman -Sy --noconfirm \
		clang llvm libbpf linux-headers \
		libelf zlib ffmpeg python python-opencv \
		iproute2 curl make gcc
else
	echo "[!] Unsupported package manager. Please ensure clang, llvm, libbpf, libelf, ffmpeg, python3, make are installed."
fi

echo "=== [2/5] Fetching Bad Apple video source ==="
if [ ! -f "$VIDEO_FILE" ]; then
	echo "[*] Downloading video from Internet Archive..."
	curl -fSL -o "$VIDEO_FILE" "$VIDEO_URL"
else
	echo "[+] Video file '$VIDEO_FILE' already exists."
fi

echo "=== [3/5] Preprocessing video into HD Unicode half-block chunks ==="
if [ ! -f "$CHUNKS_BIN" ]; then
	python3 src/preprocess.py -i "$VIDEO_FILE" -o "$CHUNKS_BIN" --width 80 --height 30 --fps 30
else
	echo "[+] Chunks binary '$CHUNKS_BIN' already exists."
fi

echo "=== [4/5] Building eBPF bytecode and userspace loader ==="
make clean
make all

echo "=== [5/5] Setup Complete ==="
DEFAULT_IFACE="$(ip route get 1.1.1.1 2>/dev/null | awk '{print $5; exit}' || echo "eth0")"

echo ""
echo "=========================================================================="
echo " Bad Apple HD eBPF/XDP Telnet Streamer is ready!"
echo " Detected active network interface: $DEFAULT_IFACE"
echo ""
echo " To start streaming, run:"
echo "   sudo ./loader -i $DEFAULT_IFACE"
echo ""
echo " If running inside a VM/WSL2 with a virtual NIC, use generic SKB mode:"
echo "   sudo ./loader -i $DEFAULT_IFACE -s"
echo ""
echo " To connect from any terminal on the network:"
echo "   telnet <YOUR_IP> 23"
echo "   # or"
echo "   nc <YOUR_IP> 23"
echo "=========================================================================="
