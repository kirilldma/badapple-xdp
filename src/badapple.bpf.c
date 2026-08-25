// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "badapple_common.h"

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_SESSIONS);
	__type(key, struct session_key);
	__type(value, struct session_val);
} sessions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CHUNKS);
	__type(key, __u32);
	__type(value, struct chunk_data);
} chunks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct stream_stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} total_chunks_map SEC(".maps");

static __always_inline __u16 csum_fold_helper(__u32 csum)
{
	#pragma unroll
	for (int i = 0; i < 4; i++) {
		if (csum >> 16)
			csum = (csum & 0xffff) + (csum >> 16);
	}
	return ~(__u16)csum;
}

static __always_inline __u16 calc_ipv4_csum(struct iphdr *iph)
{
	__u16 *buf = (__u16 *)iph;
	__u32 csum = 0;

	#pragma unroll
	for (int i = 0; i < 10; i++)
		csum += *buf++;

	return csum_fold_helper(csum);
}

static __always_inline __u16 calc_tcp_csum(struct iphdr *iph, struct tcphdr *tcph,
					   void *payload, __u16 payload_len, void *data_end)
{
	__u32 csum = 0;
	__u16 *src_ip = (__u16 *)&iph->saddr;
	__u16 *dst_ip = (__u16 *)&iph->daddr;
	__u16 *tcp_buf = (__u16 *)tcph;
	__u16 tcp_len = sizeof(struct tcphdr) + payload_len;

	csum += src_ip[0];
	csum += src_ip[1];
	csum += dst_ip[0];
	csum += dst_ip[1];
	csum += bpf_htons(IPPROTO_TCP);
	csum += bpf_htons(tcp_len);

	#pragma unroll
	for (int i = 0; i < 10; i++)
		csum += *tcp_buf++;

	if (payload_len > 0 && payload) {
		__u16 *p = (__u16 *)payload;
		#pragma unroll
		for (int i = 0; i < (CHUNK_PAYLOAD_LEN / 2); i++) {
			if ((void *)(p + 1) > data_end)
				break;
			if ((i * 2) >= payload_len)
				break;
			csum += *p++;
		}
	}

	return csum_fold_helper(csum);
}

static __always_inline void swap_mac_addresses(struct ethhdr *eth)
{
	__u8 tmp[ETH_ALEN];

	__builtin_memcpy(tmp, eth->h_dest, ETH_ALEN);
	__builtin_memcpy(eth->h_dest, eth->h_source, ETH_ALEN);
	__builtin_memcpy(eth->h_source, tmp, ETH_ALEN);
}

static __always_inline void update_stats_tx(__u64 bytes)
{
	__u32 key = 0;
	struct stream_stats *st;

	st = bpf_map_lookup_elem(&stats, &key);
	if (st) {
		__sync_fetch_and_add(&st->tx_packets, 1);
		__sync_fetch_and_add(&st->tx_bytes, bytes);
	}
}

SEC("xdp")
int badapple_streamer(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct tcphdr *tcph;
	struct session_key key;
	struct session_val *sess;
	struct session_val new_sess;
	struct chunk_data *chunk;
	__u32 client_seq, client_ack;
	__u32 server_isn;
	__u32 chunk_idx = 0;
	__u32 num_chunks = MAX_CHUNKS;
	__u32 *cfg_chunks;
	__u32 map_zero = 0;
	__u16 payload_len;
	__u16 ingress_len;
	int target_len, curr_len, delta;
	int ret;

	eth = data;
	if ((void *)(eth + 1) > data_end)
		goto pass;

	if (eth->h_proto != bpf_htons(ETH_P_IP))
		goto pass;

	iph = (void *)(eth + 1);
	if ((void *)(iph + 1) > data_end)
		goto pass;

	if (iph->protocol != IPPROTO_TCP)
		goto pass;

	if (iph->ihl < 5)
		goto pass;

	tcph = (void *)iph + (iph->ihl * 4);
	if ((void *)(tcph + 1) > data_end)
		goto pass;

	if (tcph->dest != bpf_htons(TELNET_PORT))
		goto pass;

	__builtin_memset(&key, 0, sizeof(key));
	key.saddr = iph->saddr;
	key.daddr = iph->daddr;
	key.sport = tcph->source;
	key.dport = tcph->dest;

	client_seq = bpf_ntohl(tcph->seq);
	client_ack = bpf_ntohl(tcph->ack_seq);

	if (tcph->rst) {
		bpf_map_delete_elem(&sessions, &key);
		goto drop;
	}

	if (tcph->syn && !tcph->ack) {
		server_isn = 0x13370000 + (bpf_get_prandom_u32() & 0xffff);

		__builtin_memset(&new_sess, 0, sizeof(new_sess));
		new_sess.server_seq = server_isn + 1;
		new_sess.client_seq = client_seq + 1;
		new_sess.cur_chunk = 0;
		new_sess.state = TCP_STATE_SYN_RCVD;

		ret = bpf_map_update_elem(&sessions, &key, &new_sess, BPF_ANY);
		if (ret)
			goto pass;

		curr_len = (int)((long)data_end - (long)data);
		target_len = (int)(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr));
		delta = target_len - curr_len;

		if (delta != 0) {
			ret = bpf_xdp_adjust_tail(ctx, delta);
			if (ret)
				goto pass;

			data = (void *)(long)ctx->data;
			data_end = (void *)(long)ctx->data_end;
			eth = data;
			if ((void *)(eth + 1) > data_end)
				goto drop;
			iph = (void *)(eth + 1);
			if ((void *)(iph + 1) > data_end)
				goto drop;
			tcph = (void *)(iph + 1);
			if ((void *)(tcph + 1) > data_end)
				goto drop;
		}

		swap_mac_addresses(eth);

		iph->saddr = key.daddr;
		iph->daddr = key.saddr;
		iph->tot_len = bpf_htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
		iph->ttl = 64;
		iph->check = 0;
		iph->check = calc_ipv4_csum(iph);

		tcph->source = key.dport;
		tcph->dest = key.sport;
		tcph->seq = bpf_htonl(server_isn);
		tcph->ack_seq = bpf_htonl(client_seq + 1);
		tcph->doff = 5;
		tcph->syn = 1;
		tcph->ack = 1;
		tcph->psh = 0;
		tcph->fin = 0;
		tcph->rst = 0;
		tcph->ece = 0;
		tcph->cwr = 0;
		tcph->urg = 0;
		tcph->window = bpf_htons(65535);
		tcph->urg_ptr = 0;
		tcph->check = 0;
		tcph->check = calc_tcp_csum(iph, tcph, NULL, 0, data_end);

		update_stats_tx(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr));
		return XDP_TX;
	}

	sess = bpf_map_lookup_elem(&sessions, &key);
	if (!sess)
		goto pass;

	if (tcph->fin) {
		curr_len = (int)((long)data_end - (long)data);
		target_len = (int)(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr));
		delta = target_len - curr_len;

		if (delta != 0) {
			ret = bpf_xdp_adjust_tail(ctx, delta);
			if (ret)
				goto pass;

			data = (void *)(long)ctx->data;
			data_end = (void *)(long)ctx->data_end;
			eth = data;
			if ((void *)(eth + 1) > data_end)
				goto drop;
			iph = (void *)(eth + 1);
			if ((void *)(iph + 1) > data_end)
				goto drop;
			tcph = (void *)(iph + 1);
			if ((void *)(tcph + 1) > data_end)
				goto drop;
		}

		swap_mac_addresses(eth);

		iph->saddr = key.daddr;
		iph->daddr = key.saddr;
		iph->tot_len = bpf_htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
		iph->ttl = 64;
		iph->check = 0;
		iph->check = calc_ipv4_csum(iph);

		tcph->source = key.dport;
		tcph->dest = key.sport;
		tcph->seq = bpf_htonl(sess->server_seq);
		tcph->ack_seq = bpf_htonl(client_seq + 1);
		tcph->doff = 5;
		tcph->syn = 0;
		tcph->ack = 1;
		tcph->fin = 1;
		tcph->psh = 0;
		tcph->rst = 0;
		tcph->window = bpf_htons(65535);
		tcph->urg_ptr = 0;
		tcph->check = 0;
		tcph->check = calc_tcp_csum(iph, tcph, NULL, 0, data_end);

		bpf_map_delete_elem(&sessions, &key);
		update_stats_tx(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr));
		return XDP_TX;
	}

	if (tcph->ack) {
		ingress_len = bpf_ntohs(iph->tot_len) - (iph->ihl * 4) - (tcph->doff * 4);

		if (sess->state == TCP_STATE_SYN_RCVD)
			sess->state = TCP_STATE_ESTABLISHED;

		cfg_chunks = bpf_map_lookup_elem(&total_chunks_map, &map_zero);
		if (cfg_chunks && *cfg_chunks > 0)
			num_chunks = *cfg_chunks;

		chunk_idx = sess->cur_chunk;
		if (chunk_idx >= num_chunks)
			chunk_idx = 0;

		chunk = bpf_map_lookup_elem(&chunks, &chunk_idx);
		if (!chunk) {
			chunk_idx = 0;
			chunk = bpf_map_lookup_elem(&chunks, &chunk_idx);
			if (!chunk)
				goto pass;
		}

		payload_len = chunk->len;
		if (payload_len > CHUNK_PAYLOAD_LEN || payload_len == 0)
			payload_len = CHUNK_PAYLOAD_LEN;

		curr_len = (int)((long)data_end - (long)data);
		target_len = (int)(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr) + payload_len);
		delta = target_len - curr_len;

		ret = bpf_xdp_adjust_tail(ctx, delta);
		if (ret)
			goto pass;

		data = (void *)(long)ctx->data;
		data_end = (void *)(long)ctx->data_end;
		eth = data;
		if ((void *)(eth + 1) > data_end)
			goto drop;
		iph = (void *)(eth + 1);
		if ((void *)(iph + 1) > data_end)
			goto drop;
		tcph = (void *)(iph + 1);
		if ((void *)(tcph + 1) > data_end)
			goto drop;

		void *payload = (void *)(tcph + 1);
		if (payload + payload_len > data_end)
			goto drop;

		__u64 *dst = (__u64 *)payload;
		__u64 *src = (__u64 *)chunk->data;
		#pragma unroll
		for (int i = 0; i < (CHUNK_PAYLOAD_LEN / 8); i++) {
			if ((void *)(dst + 1) > data_end)
				break;
			if ((i * 8) >= payload_len)
				break;
			*dst++ = *src++;
		}

		swap_mac_addresses(eth);

		iph->saddr = key.daddr;
		iph->daddr = key.saddr;
		iph->tot_len = bpf_htons(sizeof(struct iphdr) + sizeof(struct tcphdr) + payload_len);
		iph->ttl = 64;
		iph->check = 0;
		iph->check = calc_ipv4_csum(iph);

		tcph->source = key.dport;
		tcph->dest = key.sport;
		tcph->seq = bpf_htonl(sess->server_seq);
		tcph->ack_seq = bpf_htonl(client_seq + (ingress_len > 0 ? ingress_len : 0));
		tcph->doff = 5;
		tcph->syn = 0;
		tcph->ack = 1;
		tcph->psh = 1;
		tcph->fin = 0;
		tcph->rst = 0;
		tcph->window = bpf_htons(65535);
		tcph->urg_ptr = 0;
		tcph->check = 0;
		tcph->check = calc_tcp_csum(iph, tcph, payload, payload_len, data_end);

		sess->server_seq += payload_len;
		sess->client_seq = client_seq + ingress_len;
		sess->cur_chunk = (chunk_idx + 1) % num_chunks;
		bpf_map_update_elem(&sessions, &key, sess, BPF_EXIST);

		update_stats_tx(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr) + payload_len);
		return XDP_TX;
	}

pass:
	return XDP_PASS;

drop:
	return XDP_DROP;
}
