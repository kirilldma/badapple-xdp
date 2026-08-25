/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __BADAPPLE_COMMON_H
#define __BADAPPLE_COMMON_H

#define TELNET_PORT		23
#define CHUNK_PAYLOAD_LEN	1400
#define MAX_CHUNKS		32768
#define MAX_SESSIONS		4096

enum tcp_state {
	TCP_STATE_CLOSED = 0,
	TCP_STATE_SYN_RCVD,
	TCP_STATE_ESTABLISHED,
	TCP_STATE_FIN_WAIT,
};

struct session_key {
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
};

struct session_val {
	__u32 server_seq;
	__u32 client_seq;
	__u32 cur_chunk;
	__u8  state;
	__u8  pad[3];
};

struct chunk_data {
	__u16 len;
	__u8  data[CHUNK_PAYLOAD_LEN];
};

struct stream_stats {
	__u64 rx_packets;
	__u64 tx_packets;
	__u64 tx_bytes;
	__u64 active_sessions;
};

#endif /* __BADAPPLE_COMMON_H */
