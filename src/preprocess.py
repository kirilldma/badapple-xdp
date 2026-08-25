#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
HD Half-Block Video Preprocessor for eBPF/XDP Bad Apple Telnet Streamer.
Renders 2 vertical pixels per terminal cell using Unicode block characters (█, ▀, ▄, ' ').
"""

import os
import sys
import struct
import argparse
import subprocess

CHUNK_PAYLOAD_LEN = 1400
MAX_CHUNKS = 32768

def render_frame_block_cv2(gray, width, height, threshold=127):
    import cv2
    scaled = cv2.resize(gray, (width, height * 2), interpolation=cv2.INTER_AREA)

    lines = []
    for y in range(0, height * 2, 2):
        row_top = scaled[y]
        row_bot = scaled[y + 1] if (y + 1) < height * 2 else row_top

        line_chars = []
        for x in range(width):
            t = 1 if row_top[x] > threshold else 0
            b = 1 if row_bot[x] > threshold else 0

            if t == 1 and b == 1:
                line_chars.append("█")
            elif t == 1 and b == 0:
                line_chars.append("▀")
            elif t == 0 and b == 1:
                line_chars.append("▄")
            else:
                line_chars.append(" ")
        lines.append("".join(line_chars))

    return "\033[H" + "\r\n".join(lines) + "\r\n"

def render_frame_block_raw(raw_pixels, width, height, threshold=127):
    lines = []
    pitch = width
    for y in range(0, height * 2, 2):
        row_top = raw_pixels[y * pitch : (y + 1) * pitch]
        if (y + 1) < height * 2:
            row_bot = raw_pixels[(y + 1) * pitch : (y + 2) * pitch]
        else:
            row_bot = row_top

        line_chars = []
        for x in range(width):
            t = 1 if row_top[x] > threshold else 0
            b = 1 if row_bot[x] > threshold else 0

            if t == 1 and b == 1:
                line_chars.append("█")
            elif t == 1 and b == 0:
                line_chars.append("▀")
            elif t == 0 and b == 1:
                line_chars.append("▄")
            else:
                line_chars.append(" ")
        lines.append("".join(line_chars))

    return "\033[H" + "\r\n".join(lines) + "\r\n"

def process_video_cv2(video_path, width, height, fps=30):
    import cv2
    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        raise RuntimeError(f"Failed to open video {video_path}")

    stream_bytes = bytearray(b"\033[2J\033[?25l") # Clear screen + hide cursor
    frame_count = 0

    print(f"[*] Extracting and block-rendering via OpenCV at {width}x{height} (effective {width}x{height*2} px)...")
    while True:
        ret, frame = cap.read()
        if not ret:
            break

        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        frame_text = render_frame_block_cv2(gray, width, height)
        stream_bytes.extend(frame_text.encode("utf-8"))
        frame_count += 1

        if frame_count % 300 == 0:
            print(f"    Rendered {frame_count} frames...", end="\r", flush=True)

    cap.release()
    print(f"\n[+] Rendered {frame_count} frames into {len(stream_bytes)} stream bytes")
    return stream_bytes

def process_video_ffmpeg(video_path, width, height, fps=30):
    cmd = [
        "ffmpeg",
        "-i", video_path,
        "-vf", f"fps={fps},scale={width}:{height * 2}:flags=lanczos,format=gray",
        "-f", "rawvideo",
        "-pix_fmt", "gray",
        "-"
    ]

    print(f"[*] Extracting and block-rendering via FFmpeg at {width}x{height} (effective {width}x{height*2} px)...")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    stream_bytes = bytearray(b"\033[2J\033[?25l")
    frame_size = width * (height * 2)
    frame_count = 0

    while True:
        raw = proc.stdout.read(frame_size)
        if not raw or len(raw) < frame_size:
            break

        frame_text = render_frame_block_raw(raw, width, height)
        stream_bytes.extend(frame_text.encode("utf-8"))
        frame_count += 1

        if frame_count % 300 == 0:
            print(f"    Rendered {frame_count} frames...", end="\r", flush=True)

    proc.stdout.close()
    proc.wait()
    print(f"\n[+] Rendered {frame_count} frames into {len(stream_bytes)} stream bytes")
    return stream_bytes

def main():
    parser = argparse.ArgumentParser(description="Bad Apple HD Block-renderer Preprocessor")
    parser.add_argument("-i", "--input", default="badapple.mp4", help="Input video file path")
    parser.add_argument("-o", "--output", default="chunks.bin", help="Output binary chunks file")
    parser.add_argument("-w", "--width", type=int, default=80, help="Terminal columns (default: 80)")
    parser.add_argument("--height", type=int, default=30, help="Terminal rows (default: 30)")
    parser.add_argument("--fps", type=int, default=30, help="Target FPS (default: 30)")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"[-] Video file '{args.input}' not found", file=sys.stderr)
        sys.exit(1)

    try:
        import cv2
        stream_bytes = process_video_cv2(args.input, args.width, args.height, fps=args.fps)
    except ImportError:
        stream_bytes = process_video_ffmpeg(args.input, args.width, args.height, fps=args.fps)

    # Split stream into MTU-sized BPF chunks
    chunks_written = 0
    total_len = len(stream_bytes)
    offset = 0

    print(f"[*] Packaging stream into {CHUNK_PAYLOAD_LEN}-byte BPF chunks...")
    with open(args.output, "wb") as out_fp:
        while offset < total_len and chunks_written < MAX_CHUNKS:
            chunk_slice = stream_bytes[offset : offset + CHUNK_PAYLOAD_LEN]
            chunk_len = len(chunk_slice)
            padded = bytes(chunk_slice).ljust(CHUNK_PAYLOAD_LEN, b"\x00")
            record = struct.pack(f"<H{CHUNK_PAYLOAD_LEN}s", chunk_len, padded)
            out_fp.write(record)
            offset += chunk_len
            chunks_written += 1

    print(f"[+] Successfully wrote {chunks_written} chunks to '{args.output}' ({os.path.getsize(args.output)} bytes)")

if __name__ == "__main__":
    main()
