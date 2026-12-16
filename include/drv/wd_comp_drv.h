/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2020-2021 Huawei Technologies Co.,Ltd. All rights reserved. */

#ifndef __WD_COMP_DRV_H
#define __WD_COMP_DRV_H

#include <pthread.h>
#include <linux/types.h>

#include "../wd_comp.h"
#include "../wd_util.h"

#ifdef __cplusplus
extern "C" {
#endif

enum wd_comp_strm_pos {
	WD_COMP_STREAM_NEW,
	WD_COMP_STREAM_OLD,
};

enum wd_comp_state {
	WD_COMP_STATEFUL,
	WD_COMP_STATELESS,
};

#define WD_ZLIB_HEADER_SZ		2
#define WD_GZIP_HEADER_SZ		10

/* Streaming resume state for the variable gzip header. */
enum wd_gzip_hdr_phase {
	WD_GZIP_HDR_START = 0,
	WD_GZIP_HDR_FEXTRA_LEN,
	WD_GZIP_HDR_FEXTRA_DATA,
	WD_GZIP_HDR_FNAME,
	WD_GZIP_HDR_FCOMMENT,
	WD_GZIP_HDR_FHCRC,
	WD_GZIP_HDR_DONE,
};

struct wd_hdr_scan {
	/* absolute offset of the next unparsed byte */
	__u32 pos;
	/* FEXTRA length, kept across packets */
	__u32 xlen;
	/* enum wd_gzip_hdr_phase */
	__u8 phase;
};

/* Per-session wrapper-header cache and resume state. */
struct wd_hdr_state {
	/* partial header buffer, grows on demand */
	__u8 *cache;
	/* allocated capacity */
	__u32 cache_cap;
	/* cached bytes so far */
	__u32 cache_len;
	/* phase-machine resume state */
	struct wd_hdr_scan scan;
	/* wrapper header fully consumed */
	bool stripped;
	/* driver still holds output that a 0-length call can drain */
	bool flush_pending;
};

/*
 * Parse the wrapper header of a decompress stream's first packet.
 * Returns: >=0 = bytes to skip from new data, -WD_EAGAIN = need more
 * data (partial header cached in hdr), <0 = invalid or -WD_ENOMEM.
 */
int parse_comp_hdr(enum wd_comp_alg_type alg, struct wd_hdr_state *hdr,
		   const __u8 *src, __u32 len);

struct comp_sgl {
	void *in;
	void *out;
	void *out_seq;
	struct wd_datalist *list_src;
	struct wd_datalist *list_dst;
	struct wd_datalist *seq_start;
};

/* fixme wd_comp_msg */
struct wd_comp_msg {
	struct wd_comp_req req;
	struct wd_mm_ops *mm_ops;
	enum wd_mem_type mm_type;
	/* Store sgl addr for nosva */
	struct comp_sgl c_sgl;
	/* Denoted HW ctx cache, for stream mode */
	void *ctx_buf;
	/* Denoted by enum wd_comp_alg_type */
	enum wd_comp_alg_type alg_type;
	/* Denoted by enum wd_comp_level */
	enum wd_comp_level comp_lv;
	/* Denoted by enum wd_comp_winsz_type */
	enum wd_comp_winsz_type win_sz;
	/* Denoted by enum wd_comp_state */
	enum wd_comp_state stream_mode;
	/* Denoted by enum wd_comp_strm_pos */
	enum wd_comp_strm_pos stream_pos;
	/* Denoted by enum wd_buff_type */
	enum wd_buff_type data_fmt;
	/* Output buffer size */
	__u32 avail_out;
	/* Consumed bytes of input data */
	__u32 in_cons;
	/* Produced bytes of current operation */
	__u32 produced;
	/* Denoted by gzip isize */
	__u32 isize;
	/* Denoted by zlib/gzip CRC */
	__u32 checksum;
	/* Request identifier */
	__u32 tag;
	/* Skip hardware reception */
	bool skip_hw;
	/* Output still held by the driver can be drained without new input */
	bool out_pending;
};

struct wd_comp_msg *wd_comp_get_msg(__u32 idx, __u32 tag);

/*
 * Internal stream entry used by the zlib wrapper. It keeps the zlib inflate
 * semantics that a zero output buffer may still consume the wrapper header.
 * The public wd_do_comp_strm() keeps rejecting dst_len == 0.
 */
int wd_do_comp_strm_wrapper(handle_t h_sess, struct wd_comp_req *req);

#ifdef __cplusplus
}
#endif

#endif /* __WD_COMP_DRV_H */
