// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright 2020-2021 Huawei Technologies Co.,Ltd. All rights reserved.
 * Copyright 2020-2021 Linaro ltd.
 */

#include <stdlib.h>
#include <string.h>

#include "drv/wd_comp_drv.h"
#include "wd_comp.h"

/*
 * Wrapper-header cache: the slow-feed path caches a partial RFC 1950/1952
 * header across packets; the whole-input path parses in place without
 * allocating. It grows on demand (FNAME/FCOMMENT are unbounded) and is
 * reused across streams on the same sess.
 */
#define HDR_CACHE_INIT_CAP		64
#define HDR_CACHE_GROW_FACTOR		2

/* gzip FLG bits (RFC 1952 section 2.3.1) */
#define GZIP_FLG_FEXTRA			0x04
#define GZIP_FLG_FNAME			0x08
#define GZIP_FLG_FCOMMENT		0x10
#define GZIP_FLG_FHCRC			0x02
#define GZIP_ID1			0x1f
#define GZIP_ID2			0x8b

/* Fixed gzip header byte offsets (RFC 1952 section 2.3.1). */
#define GZIP_ID1_IDX			0
#define GZIP_ID2_IDX			1
#define GZIP_CM_IDX			2
#define GZIP_FLG_IDX			3
#define GZIP_CM_DEFLATE			0x08
#define GZIP_FEXTRA_LEN_SZ		2
#define GZIP_FHCRC_SZ			2
#define GZIP_XLEN_SHIFT			8

/* zlib header fields (RFC 1950 section 2.2). */
#define ZLIB_CM_MASK			0x0f
#define ZLIB_CM_DEFLATE			0x08
#define ZLIB_CINFO_SHIFT		4
#define ZLIB_CINFO_MAX			7
#define ZLIB_FLG_FDICT			0x20

/*
 * Pick the next variable-field phase from the FLG bits. Must return a
 * phase strictly greater than @phase; gzip_hdr_run relies on this
 * monotonicity to terminate.
 */
static __u8 gzip_next_phase(__u8 flg, __u8 phase)
{
	if (phase == WD_GZIP_HDR_FEXTRA_DATA && (flg & GZIP_FLG_FNAME))
		return WD_GZIP_HDR_FNAME;
	if (phase <= WD_GZIP_HDR_FNAME && (flg & GZIP_FLG_FCOMMENT))
		return WD_GZIP_HDR_FCOMMENT;
	if (phase <= WD_GZIP_HDR_FCOMMENT && (flg & GZIP_FLG_FHCRC))
		return WD_GZIP_HDR_FHCRC;

	return WD_GZIP_HDR_DONE;
}

/* Scan a NUL-terminated field; returns 0 when the terminator is missing. */
static int gzip_scan_nul(const __u8 *src, __u32 len, __u32 *pos)
{
	/* FNAME/FCOMMENT are NUL-terminated (RFC 1952). */
	while (*pos < len && src[*pos] != 0)
		(*pos)++;

	if (*pos >= len)
		return 0;

	(*pos)++;

	return 1;
}

/*
 * Advance the gzip header state machine. pos is absolute and only moves
 * forward, so every byte is examined at most once.
 * Returns: >0 = header length, 0 = truncated, <0 = invalid.
 */
static int gzip_hdr_run(const __u8 *src, __u32 len, struct wd_hdr_scan *scan,
			__u8 flg)
{
	__u8 phase = scan->phase;
	__u32 xlen = scan->xlen;
	__u32 pos = scan->pos;

	for (;;) {
		switch (phase) {
		case WD_GZIP_HDR_FEXTRA_LEN:
			if (len - pos < GZIP_FEXTRA_LEN_SZ)
				goto out;
			xlen = (__u32)src[pos] |
			       ((__u32)src[pos + 1] << GZIP_XLEN_SHIFT);
			pos += GZIP_FEXTRA_LEN_SZ;
			phase = WD_GZIP_HDR_FEXTRA_DATA;
			break;
		case WD_GZIP_HDR_FEXTRA_DATA:
			if (xlen > len - pos)
				goto out;
			pos += xlen;
			phase = gzip_next_phase(flg, phase);
			break;
		case WD_GZIP_HDR_FNAME:
		case WD_GZIP_HDR_FCOMMENT:
			if (!gzip_scan_nul(src, len, &pos))
				goto out;
			phase = gzip_next_phase(flg, phase);
			break;
		case WD_GZIP_HDR_FHCRC:
			if (len - pos < GZIP_FHCRC_SZ)
				goto out;
			pos += GZIP_FHCRC_SZ;
			phase = WD_GZIP_HDR_DONE;
			break;
		case WD_GZIP_HDR_DONE:
			scan->pos = pos;
			scan->xlen = xlen;
			scan->phase = phase;
			return (int)pos;
		default:
			return -WD_EINVAL;
		}
	}

out:
	scan->pos = pos;
	scan->xlen = xlen;
	scan->phase = phase;

	return 0;
}

/*
 * Parse gzip wrapper-header length (RFC 1952): 10 fixed bytes plus
 * optional FEXTRA/FNAME/FCOMMENT/FHCRC fields. On truncation (return 0)
 * scan->pos / scan->phase / scan->xlen hold the resume state.
 * Returns: >0 = header length, 0 = truncated, <0 = invalid.
 */
static int gzip_header_len(const __u8 *src, __u32 len,
			   struct wd_hdr_scan *scan)
{
	__u8 flg;

	if (scan->phase != WD_GZIP_HDR_START)
		return gzip_hdr_run(src, len, scan, src[GZIP_FLG_IDX]);

	if (len < WD_GZIP_HEADER_SZ)
		return 0;
	if (src[GZIP_ID1_IDX] != GZIP_ID1 ||
	    src[GZIP_ID2_IDX] != GZIP_ID2)
		return -WD_EINVAL;
	if (src[GZIP_CM_IDX] != GZIP_CM_DEFLATE)
		return -WD_EINVAL;

	flg = src[GZIP_FLG_IDX];
	scan->pos = WD_GZIP_HEADER_SZ;
	scan->phase = (flg & GZIP_FLG_FEXTRA) ?
		WD_GZIP_HDR_FEXTRA_LEN :
		gzip_next_phase(flg, WD_GZIP_HDR_FEXTRA_DATA);

	return gzip_hdr_run(src, len, scan, flg);
}

/*
 * Compute wrapper-header length: zlib = fixed 2B, gzip = variable.
 * Returns: >0 = header length, 0 = truncated, <0 = invalid.
 */
static int comp_hdr_len(enum wd_comp_alg_type alg, const __u8 *src, __u32 len,
			struct wd_hdr_scan *scan)
{
	if (alg == WD_ZLIB) {
		if (len < WD_ZLIB_HEADER_SZ)
			return 0;
		/* CM = 8 (deflate), CINFO <= 7 (RFC 1950 section 2.2) */
		if ((src[0] & ZLIB_CM_MASK) != ZLIB_CM_DEFLATE ||
		    (src[0] >> ZLIB_CINFO_SHIFT) > ZLIB_CINFO_MAX)
			return -WD_EINVAL;
		/* FDICT requires a preset dictionary */
		if (src[1] & ZLIB_FLG_FDICT)
			return -WD_EINVAL;
		return WD_ZLIB_HEADER_SZ;
	}

	if (alg == WD_GZIP)
		return gzip_header_len(src, len, scan);

	return 0;
}

/*
 * Ensure hdr->cache has at least need bytes of capacity. The buffer is
 * reused across streams and only grows. Returns 0 on success,
 * -WD_ENOMEM on allocation failure.
 */
static int hdr_cache_ensure(struct wd_hdr_state *hdr, __u32 need)
{
	__u32 cap;
	__u8 *p;

	if (need <= hdr->cache_cap)
		return 0;

	cap = hdr->cache_cap ? hdr->cache_cap : HDR_CACHE_INIT_CAP;
	while (cap < need) {
		if (cap > (__u32)-1 / HDR_CACHE_GROW_FACTOR) {
			cap = need;
			break;
		}
		cap *= HDR_CACHE_GROW_FACTOR;
	}

	p = malloc(cap);
	if (!p)
		return -WD_ENOMEM;

	if (hdr->cache) {
		memcpy(p, hdr->cache, hdr->cache_len);
		free(hdr->cache);
	}

	hdr->cache = p;
	hdr->cache_cap = cap;

	return 0;
}

/*
 * Parse the wrapper header of a decompress stream's first packet.
 * Returns: >=0 = bytes to skip from new data, -WD_EAGAIN = need more
 * data (partial header cached in hdr), <0 = invalid or -WD_ENOMEM.
 */
int parse_comp_hdr(enum wd_comp_alg_type alg, struct wd_hdr_state *hdr,
		   const __u8 *src, __u32 len)
{
	__u32 cached = hdr->cache_len;
	__u32 total, hlen;
	int ret;

	/* No new data: nothing to parse, avoid memcpy(NULL, ..., 0) UB. */
	if (!len)
		return -WD_EAGAIN;

	if (!cached) {
		memset(&hdr->scan, 0, sizeof(hdr->scan));
		ret = comp_hdr_len(alg, src, len, &hdr->scan);
		if (ret < 0)
			return ret;
		if (ret > 0) {
			memset(&hdr->scan, 0, sizeof(hdr->scan));
			return ret;
		}

		/* Truncated: cache this chunk and wait for the rest. */
		ret = hdr_cache_ensure(hdr, len);
		if (ret)
			return ret;
		memcpy(hdr->cache, src, len);
		hdr->cache_len = len;

		return -WD_EAGAIN;
	}

	/*
	 * Append to the cache and parse in place; the phase machine resumes
	 * from scan->pos so long FNAME/FCOMMENT fields are scanned only once.
	 */
	if (len > (__u32)-1 - cached) {
		hdr->cache_len = 0;
		return -WD_EINVAL;
	}
	total = cached + len;
	ret = hdr_cache_ensure(hdr, total);
	if (ret) {
		hdr->cache_len = 0;
		return ret;
	}
	memcpy(hdr->cache + cached, src, len);

	ret = comp_hdr_len(alg, hdr->cache, total, &hdr->scan);
	if (ret < 0) {
		hdr->cache_len = 0;
		memset(&hdr->scan, 0, sizeof(hdr->scan));
		return ret;
	}
	if (!ret) {
		/* Still truncated: keep accumulating across packets. */
		hdr->cache_len = total;
		return -WD_EAGAIN;
	}

	hlen = (__u32)ret;
	hdr->cache_len = 0;
	memset(&hdr->scan, 0, sizeof(hdr->scan));
	if (hlen < cached)
		return -WD_EINVAL;

	return (int)(hlen - cached);
}
