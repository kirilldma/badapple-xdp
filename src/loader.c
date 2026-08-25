// SPDX-License-Identifier: GPL-2.0
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <getopt.h>
#include <net/if.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "badapple_common.h"

static volatile sig_atomic_t exiting;
static int ifindex = -1;
static __u32 xdp_flags = 0;

static void sig_handler(int sig)
{
	exiting = 1;
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [OPTIONS]\n\n"
		"Options:\n"
		"  -i, --interface <dev>    Network interface to attach (e.g., eth0, lo)\n"
		"  -c, --chunks <file>      Preprocessed binary chunks file (default: chunks.bin)\n"
		"  -b, --bpf-obj <file>     BPF object file (default: badapple.bpf.o)\n"
		"  -s, --skb-mode           Force generic SKB XDP mode (for virtual NICs/WSL2)\n"
		"  -u, --unload             Unload XDP program from interface and exit\n"
		"  -h, --help               Show this help message\n",
		prog);
}

static int load_and_populate_chunks(int map_fd, int total_map_fd, const char *path)
{
	FILE *fp;
	struct chunk_data chunk;
	__u32 count = 0;
	__u32 key_zero = 0;
	size_t read_bytes;

	fp = fopen(path, "rb");
	if (!fp) {
		fprintf(stderr, "[-] Failed to open chunks file '%s': %s\n", path, strerror(errno));
		return -errno;
	}

	printf("[*] Populating BPF chunks map from '%s'...\n", path);

	while ((read_bytes = fread(&chunk, sizeof(struct chunk_data), 1, fp)) == 1) {
		if (count >= MAX_CHUNKS) {
			fprintf(stderr, "[!] Max chunks limit (%d) reached\n", MAX_CHUNKS);
			break;
		}

		if (bpf_map_update_elem(map_fd, &count, &chunk, BPF_ANY) < 0) {
			fprintf(stderr, "[-] Failed to update chunk %u in BPF map: %s\n", count, strerror(errno));
			fclose(fp);
			return -errno;
		}
		count++;
		if (count % 1000 == 0)
			printf("    Loaded %u chunks...\r", count);
	}

	fclose(fp);

	if (count == 0) {
		fprintf(stderr, "[-] No valid chunks loaded from '%s'\n", path);
		return -EINVAL;
	}

	if (bpf_map_update_elem(total_map_fd, &key_zero, &count, BPF_ANY) < 0) {
		fprintf(stderr, "[-] Failed to set total chunks in config map: %s\n", strerror(errno));
		return -errno;
	}

	printf("[+] Successfully loaded %u HD chunks into BPF array map\n", count);
	return count;
}

int main(int argc, char **argv)
{
	struct bpf_object *obj = NULL;
	struct bpf_program *prog = NULL;
	const char *ifname = NULL;
	const char *chunks_path = "chunks.bin";
	const char *bpf_obj_path = "badapple.bpf.o";
	struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
	int chunks_map_fd, total_map_fd, stats_map_fd;
	int prog_fd = -1;
	int unload_only = 0;
	int opt, err = 0;

	static struct option long_options[] = {
		{ "interface", required_argument, 0, 'i' },
		{ "chunks",    required_argument, 0, 'c' },
		{ "bpf-obj",   required_argument, 0, 'b' },
		{ "skb-mode",  no_argument,       0, 's' },
		{ "unload",    no_argument,       0, 'u' },
		{ "help",      no_argument,       0, 'h' },
		{ 0, 0, 0, 0 }
	};

	while ((opt = getopt_long(argc, argv, "i:c:b:suh", long_options, NULL)) != -1) {
		switch (opt) {
		case 'i':
			ifname = optarg;
			break;
		case 'c':
			chunks_path = optarg;
			break;
		case 'b':
			bpf_obj_path = optarg;
			break;
		case 's':
			xdp_flags |= 2; /* XDP_FLAGS_SKB_MODE */
			break;
		case 'u':
			unload_only = 1;
			break;
		case 'h':
		default:
			print_usage(argv[0]);
			return 0;
		}
	}

	if (!ifname) {
		fprintf(stderr, "[-] Error: Network interface (-i/--interface) is required\n");
		print_usage(argv[0]);
		return 1;
	}

	ifindex = if_nametoindex(ifname);
	if (!ifindex) {
		fprintf(stderr, "[-] Interface '%s' not found: %s\n", ifname, strerror(errno));
		return 1;
	}

	if (unload_only) {
		printf("[*] Detaching XDP program from %s (ifindex %d)...\n", ifname, ifindex);
		bpf_xdp_detach(ifindex, 0, NULL);
		bpf_xdp_detach(ifindex, 2, NULL); /* SKB mode */
		bpf_xdp_detach(ifindex, 4, NULL); /* DRV mode */
		printf("[+] Detached successfully\n");
		return 0;
	}

	if (setrlimit(RLIMIT_MEMLOCK, &rlim)) {
		fprintf(stderr, "[!] Warning: Failed to set RLIMIT_MEMLOCK: %s\n", strerror(errno));
	}

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	printf("[*] Opening BPF object '%s'...\n", bpf_obj_path);
	obj = bpf_object__open_file(bpf_obj_path, NULL);
	if (libbpf_get_error(obj)) {
		err = libbpf_get_error(obj);
		fprintf(stderr, "[-] Failed to open BPF object: %s\n", strerror(err));
		return 1;
	}

	printf("[*] Loading BPF bytecode into kernel...\n");
	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "[-] Failed to load BPF object: %d\n", err);
		goto out;
	}

	prog = bpf_object__find_program_by_name(obj, "badapple_streamer");
	if (!prog) {
		fprintf(stderr, "[-] Failed to find BPF program 'badapple_streamer'\n");
		err = -ENOENT;
		goto out;
	}

	prog_fd = bpf_program__fd(prog);
	if (prog_fd < 0) {
		fprintf(stderr, "[-] Invalid program file descriptor\n");
		err = -EINVAL;
		goto out;
	}

	chunks_map_fd = bpf_object__find_map_fd_by_name(obj, "chunks");
	total_map_fd = bpf_object__find_map_fd_by_name(obj, "total_chunks_map");
	stats_map_fd = bpf_object__find_map_fd_by_name(obj, "stats");

	if (chunks_map_fd < 0 || total_map_fd < 0 || stats_map_fd < 0) {
		fprintf(stderr, "[-] Failed to find BPF maps in object\n");
		err = -ENOENT;
		goto out;
	}

	err = load_and_populate_chunks(chunks_map_fd, total_map_fd, chunks_path);
	if (err < 0)
		goto out;

	if (!(xdp_flags & 2)) {
		printf("[*] Attempting native driver XDP mode on %s...\n", ifname);
		err = bpf_xdp_attach(ifindex, prog_fd, 4 /* XDP_FLAGS_DRV_MODE */, NULL);
		if (err) {
			printf("[!] Native XDP failed (%d), falling back to generic SKB mode...\n", err);
			xdp_flags |= 2;
		} else {
			xdp_flags |= 4;
		}
	}

	if (xdp_flags & 2) {
		printf("[*] Attaching XDP program in SKB mode on %s...\n", ifname);
		err = bpf_xdp_attach(ifindex, prog_fd, 2 /* XDP_FLAGS_SKB_MODE */, NULL);
		if (err) {
			fprintf(stderr, "[-] Failed to attach XDP program: %d\n", err);
			goto out;
		}
	}

	printf("\n========================================================\n");
	printf("  [+] Bad Apple HD eBPF/XDP Telnet Streamer is RUNNING\n");
	printf("  [+] Interface: %s (ifindex %d)\n", ifname, ifindex);
	printf("  [+] Mode:      %s\n", (xdp_flags & 4) ? "Native DRV" : "Generic SKB");
	printf("  [+] Port:      TCP 23 (Telnet)\n");
	printf("  [+] Connect:   telnet <host_ip> 23  OR  nc <host_ip> 23\n");
	printf("========================================================\n\n");

	while (!exiting) {
		__u32 key = 0;
		struct stream_stats st = { 0 };

		bpf_map_lookup_elem(stats_map_fd, &key, &st);

		printf("\r[*] Stats -> TX Packets: %-10llu | TX Bytes: %-12llu (%.2f MB)",
		       st.tx_packets, st.tx_bytes, (double)st.tx_bytes / (1024.0 * 1024.0));
		fflush(stdout);

		sleep(1);
	}

	printf("\n[*] Cleaning up and detaching XDP program...\n");
	bpf_xdp_detach(ifindex, xdp_flags, NULL);
	printf("[+] Successfully detached. Exiting.\n");
	err = 0;

out:
	if (obj)
		bpf_object__close(obj);
	return err < 0 ? -err : err;
}
