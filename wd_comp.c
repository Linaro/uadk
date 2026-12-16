// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright 2020-2021 Huawei Technologies Co.,Ltd. All rights reserved.
 * Copyright 2020-2021 Linaro ltd.
 */

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "drv/wd_comp_drv.h"
#include "wd_comp.h"

#define HW_CTX_SIZE			0x10000
#define STREAM_CHUNK			(128 * 1024)
#define WD_COMP_ALG_TYPE_V1		"comp"

static const char *wd_comp_alg_name[WD_COMP_ALG_MAX] = {
	"deflate", "zlib", "gzip", "lz77_zstd", "lz4", "lz77_only"
};

struct wd_comp_sess {
	enum wd_comp_alg_type alg_type;
	enum wd_comp_level comp_lv;
	enum wd_comp_winsz_type win_sz;
	enum wd_comp_strm_pos stream_pos;
	__u32 isize;
	__u32 checksum;
	__u8 *ctx_buf;
	void *sched_key;
	struct wd_mm_ops mm_ops;
	enum wd_mem_type mm_type;
	bool strm_ctx_fixed;
	__u32 strm_sync_ctx_idx;
	struct wd_hdr_state hdr;
};

struct wd_comp_setting {
	enum wd_status status;
	enum wd_init_type init_type;
	struct wd_ctx_config_internal config;
	struct wd_sched sched;
	struct wd_async_msg_pool pool;
	void *dlhandle;
	void *dlh_list;
} wd_comp_setting;

struct wd_env_config wd_comp_env_config;
static struct wd_init_attrs wd_comp_init_attrs;

static void wd_comp_close_driver(int init_type)
{
#ifndef WD_STATIC_DRV
	if (init_type == WD_TYPE_V2) {
		wd_dlclose_drv(wd_comp_setting.dlh_list);
		wd_comp_setting.dlh_list = NULL;
		return;
	}

	if (wd_comp_setting.dlhandle) {
		dlclose(wd_comp_setting.dlhandle);
		wd_comp_setting.dlhandle = NULL;
	}
#else
	hisi_zip_remove();
#endif
}

static int wd_comp_open_driver(int init_type)
{
#ifndef WD_STATIC_DRV
	char lib_path[PATH_MAX];
	int ret;

	if (init_type == WD_TYPE_V2) {
		/*
		 * Driver lib file path could set by env param.
		 * then open them by wd_dlopen_drv()
		 * use NULL means dynamic query path
		 */
		wd_comp_setting.dlh_list = wd_dlopen_drv(NULL);
		if (!wd_comp_setting.dlh_list) {
			WD_ERR("fail to open driver lib files.\n");
			return -WD_EINVAL;
		}

		return WD_SUCCESS;
	}

	ret = wd_get_lib_file_path("libhisi_zip.so", lib_path, false);
	if (ret)
		return ret;

	wd_comp_setting.dlhandle = dlopen(lib_path, RTLD_NOW);
	if (!wd_comp_setting.dlhandle) {
		WD_ERR("failed to open libhisi_zip.so, %s\n", dlerror());
		return -WD_EINVAL;
	}
#else
	hisi_zip_probe();
	if (init_type == WD_TYPE_V2)
		return WD_SUCCESS;
#endif
	return WD_SUCCESS;
}

static bool wd_comp_atfork_registered;

static void wd_comp_clear_status(void)
{
	wd_alg_clear_init(&wd_comp_setting.status);
}

static bool wd_comp_alg_check(const char *alg_name)
{
	int i;

	for (i = 0; i < WD_COMP_ALG_MAX; i++) {
		/* Some algorithms do not support all modes */
		if (!wd_comp_alg_name[i] || !strlen(wd_comp_alg_name[i]))
			continue;
		if (!strcmp(alg_name, wd_comp_alg_name[i]))
			return true;
	}

	return false;
}

static int wd_comp_init_nolock(struct wd_ctx_config *config, struct wd_sched *sched)
{
	int ret;

	ret = wd_set_epoll_en("WD_COMP_EPOLL_EN",
			      &wd_comp_setting.config.epoll_en);
	if (ret < 0)
		return ret;

	wd_comp_setting.config.alg_name = COMP_ALG;
	ret = wd_init_ctx_config(&wd_comp_setting.config, config);
	if (ret < 0)
		return ret;

	ret = wd_init_sched(&wd_comp_setting.sched, sched);
	if (ret < 0)
		goto out_clear_ctx_config;

	ret = wd_init_async_request_pool(&wd_comp_setting.pool,
					 config, WD_POOL_MAX_ENTRIES,
					 sizeof(struct wd_comp_msg));
	if (ret < 0)
		goto out_clear_sched;

	return 0;

out_clear_sched:
	wd_clear_sched(&wd_comp_setting.sched);
out_clear_ctx_config:
	wd_clear_ctx_config(&wd_comp_setting.config);
	return ret;
}

static void wd_comp_uninit_nolock(void)
{
	/* Uninit async request pool */
	wd_uninit_async_request_pool(&wd_comp_setting.pool);

	/* Unset config, sched, driver */
	wd_clear_sched(&wd_comp_setting.sched);
}

int wd_comp_init(struct wd_ctx_config *config, struct wd_sched *sched)
{
	__u32 drv_count;
	int ret;

	if (!wd_comp_atfork_registered) {
		if (pthread_atfork(NULL, NULL, wd_comp_clear_status) == 0)
			wd_comp_atfork_registered = true;
	}

	ret = wd_alg_try_init(&wd_comp_setting.status);
	if (ret)
		return ret;

	ret = wd_init_param_check(config, sched);
	if (ret)
		goto out_clear_init;

	ret = wd_comp_open_driver(WD_TYPE_V1);
	if (ret)
		goto out_clear_init;

	ret = wd_comp_init_nolock(config, sched);
	if (ret)
		goto out_clear_driver;

	ret = wd_get_drv_array(WD_COMP_ALG_TYPE_V1, TASK_HW, "hisi_zip",
			&wd_comp_setting.config.drv_array, &drv_count);
	if (ret) {
		WD_ERR("driver discovery failed!\n");
		goto out_uninit_nolock;
	}

	wd_comp_setting.config.drv_count = drv_count;
	wd_comp_setting.init_type = WD_TYPE_V1;
	ret = wd_ctx_bind_drivers(&wd_comp_setting.config, NULL, WD_TYPE_V1);
	if (ret) {
		WD_ERR("driver binding failed!\n");
		goto out_free_drv_array;
	}

	ret = wd_alg_init_driver(&wd_comp_setting.config);
	if (ret)
		goto out_unbind_drivers;

	wd_alg_set_init(&wd_comp_setting.status);

	return 0;

out_unbind_drivers:
	wd_ctx_unbind_drivers(&wd_comp_setting.config);
out_free_drv_array:
	wd_put_drv_array(wd_comp_setting.config.drv_array, drv_count);
	wd_comp_setting.config.drv_array = NULL;
	wd_comp_setting.config.drv_count = 0;
out_uninit_nolock:
	wd_comp_uninit_nolock();
out_clear_driver:
	wd_comp_close_driver(WD_TYPE_V1);
out_clear_init:
	wd_alg_clear_init(&wd_comp_setting.status);
	return ret;
}

void wd_comp_uninit(void)
{
	enum wd_status status;

	wd_alg_get_init(&wd_comp_setting.status, &status);
	if (status != WD_INIT)
		return;

	wd_alg_uninit_driver(&wd_comp_setting.config);
	wd_ctx_unbind_drivers(&wd_comp_setting.config);

	wd_put_drv_array(wd_comp_setting.config.drv_array,
			     wd_comp_setting.config.drv_count);
	wd_comp_setting.config.drv_array = NULL;
	wd_comp_setting.config.drv_count = 0;

	wd_comp_uninit_nolock();
	wd_comp_close_driver(WD_TYPE_V1);
	wd_alg_clear_init(&wd_comp_setting.status);
}

int wd_comp_init2_(char *alg, __u32 sched_type, int task_type, struct wd_ctx_params *ctx_params)
{
	struct wd_ctx_nums comp_ctx_num[WD_DIR_MAX] = {0};
	struct wd_ctx_params comp_ctx_params = {0};
	int state, ret = -WD_EINVAL;
	int try_cnt = 0;
	bool flag;

	if (!wd_comp_atfork_registered) {
		if (pthread_atfork(NULL, NULL, wd_comp_clear_status) == 0)
			wd_comp_atfork_registered = true;
	}

	state = wd_alg_try_init(&wd_comp_setting.status);
	if (state)
		return state;

	if (!alg || sched_type >= SCHED_POLICY_BUTT ||
	    task_type < 0 || task_type >= TASK_MAX_TYPE) {
		WD_ERR("invalid: input param is wrong!\n");
		goto out_uninit;
	}

	flag = wd_comp_alg_check(alg);
	if (!flag) {
		WD_ERR("invalid: comp:%s unsupported!\n", alg);
		goto out_uninit;
	}

	state = wd_comp_open_driver(WD_TYPE_V2);
	if (state)
		goto out_uninit;

	while (ret != 0) {
		if (try_cnt++ >= WD_INIT2_MAX_RETRY) {
			WD_ERR("failed to init2 after %d retries.\n",
			       WD_INIT2_MAX_RETRY);
			goto out_dlclose;
		}
		memset(&wd_comp_setting.config, 0, sizeof(struct wd_ctx_config_internal));

		/* Init ctx param and prepare for ctx request */
		comp_ctx_params.ctx_set_num = comp_ctx_num;
		ret = wd_ctx_param_init(&comp_ctx_params, ctx_params,
					alg, WD_COMP_TYPE, WD_DIR_MAX);
		if (ret) {
			if (ret == -WD_EAGAIN) {
				continue;
			}
			goto out_dlclose;
		}

		(void)strcpy(wd_comp_init_attrs.alg, alg);
		wd_comp_init_attrs.sched_type = sched_type;
		wd_comp_init_attrs.task_type = task_type;
		wd_comp_init_attrs.ctx_params = &comp_ctx_params;
		wd_comp_init_attrs.alg_init = wd_comp_init_nolock;
		wd_comp_init_attrs.alg_poll_ctx = wd_comp_poll_ctx;
		ret = wd_alg_attrs_init(&wd_comp_init_attrs);
		if (ret) {
			if (ret == -WD_ENODEV) {
				wd_ctx_param_uninit(&comp_ctx_params);
				continue;
			}
			WD_ERR("fail to init alg attrs.\n");
			goto out_params_uninit;
		}
	}

	wd_comp_setting.init_type = WD_TYPE_V2;
	ret = wd_ctx_bind_drivers(&wd_comp_setting.config,
				  wd_comp_init_attrs.ctx_config_internal,
				  WD_TYPE_V2);
	if (ret) {
		WD_ERR("driver binding failed!\n");
		goto out_uninit_nolock;
	}

	ret = wd_alg_init_driver(&wd_comp_setting.config);
	if (ret)
		goto out_unbind_drivers;

	wd_alg_set_init(&wd_comp_setting.status);
	wd_ctx_param_uninit(&comp_ctx_params);

	return ret;

out_unbind_drivers:
	wd_ctx_unbind_drivers(&wd_comp_setting.config);
out_uninit_nolock:
	wd_comp_uninit_nolock();
	wd_alg_attrs_uninit(&wd_comp_init_attrs);
out_params_uninit:
	wd_ctx_param_uninit(&comp_ctx_params);
out_dlclose:
	wd_comp_close_driver(WD_TYPE_V2);
out_uninit:
	wd_alg_clear_init(&wd_comp_setting.status);
	return ret;
}

void wd_comp_uninit2(void)
{
	enum wd_status status;

	wd_alg_get_init(&wd_comp_setting.status, &status);
	if (status != WD_INIT)
		return;

	wd_alg_uninit_driver(&wd_comp_setting.config);
	wd_ctx_unbind_drivers(&wd_comp_setting.config);
	wd_comp_setting.config.drv_array = NULL;
	wd_comp_setting.config.drv_count = 0;
	wd_comp_uninit_nolock();

	wd_alg_attrs_uninit(&wd_comp_init_attrs);
	wd_comp_close_driver(WD_TYPE_V2);
	wd_alg_clear_init(&wd_comp_setting.status);
}

struct wd_comp_msg *wd_comp_get_msg(__u32 idx, __u32 tag)
{
	return wd_find_msg_in_pool(&wd_comp_setting.pool, idx, tag);
}

int wd_comp_poll_ctx(__u32 idx, __u32 expt, __u32 *count)
{
	struct wd_ctx_config_internal *config = &wd_comp_setting.config;
	struct wd_comp_msg resp_msg = {0};
	struct wd_ctx_internal *ctx;
	struct wd_comp_msg *msg;
	struct wd_comp_req *req;
	__u64 recv_count = 0;
	__u32 tmp = expt;
	int ret;

	if (unlikely(!count || !expt)) {
		WD_ERR("invalid: comp poll count or expt is 0!\n");
		return -WD_EINVAL;
	}

	*count = 0;

	ret = wd_check_ctx(config, CTX_MODE_ASYNC, idx);
	if (unlikely(ret))
		return ret;

	ctx = config->ctxs + idx;

	do {
		ret = ctx->drv->recv(ctx->ctx, &resp_msg);
		if (unlikely(ret < 0)) {
			if (ret == -WD_HW_EACCESS)
				WD_ERR("wd comp recv hw error!\n");
			return ret;
		}

		recv_count++;

		msg = wd_find_msg_in_pool(&wd_comp_setting.pool, idx,
					  resp_msg.tag);
		if (unlikely(!msg)) {
			WD_ERR("failed to find msg from pool!\n");
			return -WD_EINVAL;
		}

		req = &msg->req;
		req->src_len = msg->in_cons;
		req->dst_len = msg->produced;
		req->cb(req, req->cb_param);

		/* free msg cache to msg_pool */
		wd_put_msg_to_pool(&wd_comp_setting.pool, idx, resp_msg.tag);
		*count = recv_count;
	} while (--tmp);

	return ret;
}

static int wd_comp_check_sess_params(struct wd_comp_sess_setup *setup)
{
	if (!setup) {
		WD_ERR("invalid: setup is NULL!\n");
		return -WD_EINVAL;
	}

	if (setup->alg_type >= WD_COMP_ALG_MAX)  {
		WD_ERR("invalid: alg_type is %u!\n", setup->alg_type);
		return -WD_EINVAL;
	}

	if (setup->op_type >= WD_DIR_MAX)  {
		WD_ERR("invalid: op_type is %u!\n", setup->op_type);
		return -WD_EINVAL;
	}

	if (setup->op_type == WD_DIR_DECOMPRESS)
		return WD_SUCCESS;

	if (setup->comp_lv > WD_COMP_L15) {
		WD_ERR("invalid: comp_lv is %u!\n", setup->comp_lv);
		return -WD_EINVAL;
	}

	if (setup->win_sz > WD_COMP_WS_32K) {
		WD_ERR("invalid: win_sz is %u!\n", setup->win_sz);
		return -WD_EINVAL;
	}

	return WD_SUCCESS;
}

static int wd_alloc_ctx_buf(struct wd_mm_ops *mm_ops, struct wd_comp_sess *sess)
{
	sess->ctx_buf = mm_ops->alloc(mm_ops->usr, HW_CTX_SIZE);
	if (!sess->ctx_buf)
		return -WD_ENOMEM;

	memset(sess->ctx_buf, 0, HW_CTX_SIZE);

	return WD_SUCCESS;
}

static void wd_free_ctx_buf(struct wd_mm_ops *mm_ops, struct wd_comp_sess *sess)
{
	mm_ops->free(mm_ops->usr, sess->ctx_buf);
	sess->ctx_buf = NULL;
}

handle_t wd_comp_alloc_sess(struct wd_comp_sess_setup *setup)
{
	struct wd_sched_params params = {0};
	const char *target_alg_name;
	struct wd_comp_sess *sess;
	int ret;

	ret = wd_comp_check_sess_params(setup);
	if (ret)
		return (handle_t)0;

	sess = calloc(1, sizeof(struct wd_comp_sess));
	if (!sess)
		return (handle_t)0;

	target_alg_name = wd_comp_alg_name[setup->alg_type];

	ret = wd_drv_alg_support(target_alg_name, &wd_comp_setting.config);
	if (!ret) {
		WD_ERR("failed to support algorithm: %s!\n", target_alg_name);
		goto sess_err;
	}

	/* Memory type set */
	ret = wd_mem_ops_init(wd_comp_setting.config.ctxs[0].ctx, &setup->mm_ops, setup->mm_type);
	if (ret) {
		WD_ERR("failed to init memory ops!\n");
		goto sess_err;
	}

	ret = wd_alloc_ctx_buf(&setup->mm_ops, sess);
	if (ret)
		goto sess_err;

	sess->alg_type = setup->alg_type;
	sess->comp_lv = setup->comp_lv;
	sess->win_sz = setup->win_sz;
	sess->stream_pos = WD_COMP_STREAM_NEW;
	sess->strm_ctx_fixed = false;
	sess->hdr.stripped = false;
	sess->strm_sync_ctx_idx = 0;

	sess->mm_type = setup->mm_type;
	memcpy(&sess->mm_ops, &setup->mm_ops, sizeof(struct wd_mm_ops));

	/* Some simple scheduler don't need scheduling parameters */
	sess->sched_key = (void *)wd_comp_setting.sched.sched_init(
		     wd_comp_setting.sched.h_sched_ctx, setup->sched_param);
	if (WD_IS_ERR(sess->sched_key)) {
		WD_ERR("failed to init session schedule key!\n");
		goto sched_err;
	}

	/* Set compat filtering parameters for session-ctx matching */
	params.alg_name = target_alg_name;
	params.ctxs = wd_comp_setting.config.ctxs;
	wd_comp_setting.sched.set_param(wd_comp_setting.sched.h_sched_ctx,
									sess->sched_key, &params);

	return (handle_t)sess;

sched_err:
	wd_free_ctx_buf(&setup->mm_ops, sess);
sess_err:
	free(sess);
	return (handle_t)0;
}

void wd_comp_free_sess(handle_t h_sess)
{
	struct wd_comp_sess *sess = (struct wd_comp_sess *)h_sess;

	if (!sess)
		return;

	if (sess->ctx_buf)
		wd_free_ctx_buf(&sess->mm_ops, sess);

	if (sess->sched_key) {
		if (wd_comp_setting.sched.sched_uninit)
			wd_comp_setting.sched.sched_uninit(
				wd_comp_setting.sched.h_sched_ctx,
				(handle_t)sess->sched_key);
		else
			free(sess->sched_key);
	}

	free(sess->hdr.cache);

	free(sess);
}

int wd_comp_reset_sess(handle_t h_sess)
{
	struct wd_comp_sess *sess = (struct wd_comp_sess *)h_sess;

	if (!sess) {
		WD_ERR("invalid: sess is NULL!\n");
		return -WD_EINVAL;
	}

	sess->stream_pos = WD_COMP_STREAM_NEW;
	sess->hdr.flush_pending = false;

	if (sess->ctx_buf)
		memset(sess->ctx_buf, 0, HW_CTX_SIZE);

	sess->hdr.cache_len = 0;
	memset(&sess->hdr.scan, 0, sizeof(sess->hdr.scan));
	sess->hdr.stripped = false;

	return 0;
}

static void fill_comp_msg(struct wd_comp_sess *sess, struct wd_comp_msg *msg,
			  struct wd_comp_req *req)
{
	memcpy(&msg->req, req, sizeof(struct wd_comp_req));

	msg->alg_type = sess->alg_type;
	msg->comp_lv = sess->comp_lv;
	msg->win_sz = sess->win_sz;
	msg->avail_out = req->dst_len;

	msg->mm_type = sess->mm_type;
	msg->mm_ops = &sess->mm_ops;

	msg->req.last = 1;
}

static int wd_check_alg_buff_size(struct wd_comp_req *req,
				  struct wd_comp_sess *sess,
				  bool allow_zero_dst)
{
	if (!req->dst_len) {
		/*
		 * A gzip/zlib stream may still consume the wrapper header when
		 * no output space is left, matching zlib inflate semantics.
		 */
		if (allow_zero_dst)
			return 0;

		WD_ERR("invalid: dst_len is 0!\n");
		return -WD_EINVAL;
	}

	/*
	 * Only the first package needs to be checked,
	 * the middle and last packages do not need to be checked
	 */
	if (sess->stream_pos != WD_COMP_STREAM_NEW)
		return 0;

	if (sess->alg_type == WD_ZLIB) {
		if (req->dst_len <= WD_ZLIB_HEADER_SZ && req->op_type == WD_DIR_COMPRESS) {
			WD_ERR("invalid: zlib dst_len(%u) is too small!\n", req->dst_len);
			return -WD_EINVAL;
		}
	}

	if (sess->alg_type == WD_GZIP) {
		if (req->dst_len <= WD_GZIP_HEADER_SZ && req->op_type == WD_DIR_COMPRESS) {
			WD_ERR("invalid: gzip dst_len(%u) is too small!\n", req->dst_len);
			return -WD_EINVAL;
		}
	}

	return 0;
}

static int wd_comp_check_buffer(struct wd_comp_req *req,
				struct wd_comp_sess *sess,
				bool allow_zero_dst)
{
	if (req->data_fmt == WD_FLAT_BUF) {
		if (unlikely(!req->src || !req->dst)) {
			WD_ERR("invalid: src or dst is NULL!\n");
			return -WD_EINVAL;
		}
	} else if (req->data_fmt == WD_SGL_BUF) {
		if (unlikely(!req->list_src || !req->list_dst)) {
			WD_ERR("invalid: list_src or list_dst is NULL!\n");
			return -WD_EINVAL;
		}
	}

	return wd_check_alg_buff_size(req, sess, allow_zero_dst);
}

static int wd_comp_check_params(struct wd_comp_sess *sess,
				struct wd_comp_req *req,
				__u8 mode,
				bool allow_zero_dst)
{
	int ret;

	if (unlikely(!sess || !req)) {
		WD_ERR("invalid: sess or req is NULL!\n");
		return -WD_EINVAL;
	}

	if (unlikely(req->data_fmt > WD_SGL_BUF)) {
		WD_ERR("invalid: data_fmt is %u!\n", req->data_fmt);
		return -WD_EINVAL;
	}

	ret = wd_comp_check_buffer(req, sess, allow_zero_dst);
	if (unlikely(ret))
		return ret;

	if (unlikely(req->op_type != WD_DIR_COMPRESS &&
		     req->op_type != WD_DIR_DECOMPRESS)) {
		WD_ERR("invalid: op_type is %u!\n", req->op_type);
		return -WD_EINVAL;
	}

	if (unlikely(mode == CTX_MODE_ASYNC && !req->cb)) {
		WD_ERR("invalid: async comp cb is NULL!\n");
		return -WD_EINVAL;
	}

	if (unlikely(mode == CTX_MODE_ASYNC && !req->cb_param)) {
		WD_ERR("invalid: async comp cb param is NULL!\n");
		return -WD_EINVAL;
	}

	if (unlikely(mode == CTX_MODE_SYNC && req->cb)) {
		WD_ERR("invalid: sync comp cb should be NULL!\n");
		return -WD_EINVAL;
	}

	return 0;
}

static int wd_comp_sync_job(struct wd_comp_sess *sess,
			    struct wd_comp_req *req,
			    struct wd_comp_msg *msg)
{
	struct wd_ctx_config_internal *config = &wd_comp_setting.config;
	handle_t h_sched_ctx = wd_comp_setting.sched.h_sched_ctx;
	struct wd_msg_handle msg_handle;
	struct wd_ctx_internal *ctx;
	__u32 idx;
	int ret;

	if (msg->stream_mode == WD_COMP_STATEFUL) {
		if (!sess->strm_ctx_fixed) {
			idx = wd_comp_setting.sched.pick_next_ctx(h_sched_ctx,
								  sess->sched_key, CTX_MODE_SYNC);
			if (unlikely(idx >= config->ctx_num))
				return -WD_EINVAL;

			sess->strm_sync_ctx_idx = idx;
			sess->strm_ctx_fixed = true;
		} else {
			idx = sess->strm_sync_ctx_idx;
		}
	} else {
		idx = wd_comp_setting.sched.pick_next_ctx(h_sched_ctx,
							  sess->sched_key, CTX_MODE_SYNC);
	}

	ret = wd_check_ctx(config, CTX_MODE_SYNC, idx);
	if (unlikely(ret))
		return ret;

	wd_dfx_msg_cnt(config, WD_CTX_CNT_NUM, idx);
	ctx = config->ctxs + idx;

	msg_handle.send = ctx->drv->send;
	msg_handle.recv = ctx->drv->recv;

	pthread_spin_lock(&ctx->lock);
	ret = wd_handle_msg_sync(&msg_handle, ctx->ctx, msg,
				 NULL, config->epoll_en);
	pthread_spin_unlock(&ctx->lock);

	return ret;
}

/*
 * Stateless decompress still needs the whole fixed wrapper header in one
 * request: the driver skips a fixed-length header itself and there is no
 * cross-packet cache on that path. Only the stateful path (wd_do_comp_strm)
 * supports a partial header across packets.
 */
static int wd_check_stateless_decomp_src(struct wd_comp_sess *sess,
					 struct wd_comp_req *req)
{
	__u32 hdr_sz;

	if (req->op_type != WD_DIR_DECOMPRESS)
		return 0;

	if (sess->alg_type == WD_ZLIB)
		hdr_sz = WD_ZLIB_HEADER_SZ;
	else if (sess->alg_type == WD_GZIP)
		hdr_sz = WD_GZIP_HEADER_SZ;
	else
		return 0;

	if (req->src_len <= hdr_sz) {
		WD_ERR("invalid: stateless decompress src_len(%u) is too small!\n",
		       req->src_len);
		return -WD_EINVAL;
	}

	return 0;
}

int wd_do_comp_sync(handle_t h_sess, struct wd_comp_req *req)
{
	struct wd_comp_sess *sess = (struct wd_comp_sess *)h_sess;
	struct wd_comp_msg msg;
	int ret;

	ret = wd_comp_check_params(sess, req, CTX_MODE_SYNC, false);
	if (unlikely(ret))
		return ret;

	if (unlikely(!req->src_len)) {
		WD_ERR("invalid: req src_len is 0!\n");
		return -WD_EINVAL;
	}

	ret = wd_check_stateless_decomp_src(sess, req);
	if (unlikely(ret))
		return ret;

	memset(&msg, 0, sizeof(struct wd_comp_msg));

	fill_comp_msg(sess, &msg, req);
	msg.ctx_buf = sess->ctx_buf;
	msg.stream_mode = WD_COMP_STATELESS;

	ret = wd_comp_sync_job(sess, req, &msg);
	if (unlikely(ret))
		return ret;

	req->src_len = msg.in_cons;
	req->dst_len = msg.produced;
	req->status = msg.req.status;

	return 0;
}

/* Prepare one chunk request from the remaining input/output. */
static void wd_comp_sync2_prepare(struct wd_comp_req *req,
				  struct wd_comp_req *strm_req,
				  __u32 total_avail_in,
				  __u32 total_avail_out)
{
	__u32 chunk = STREAM_CHUNK;

	strm_req->src_len = total_avail_in > chunk ? chunk : total_avail_in;
	strm_req->dst_len = total_avail_out > chunk ? chunk : total_avail_out;
	if (req->op_type == WD_DIR_COMPRESS && total_avail_in <= chunk)
		strm_req->last = 1;
}

/*
 * Consume a chunk that held only wrapper-header bytes (EAGAIN with
 * stream_pos still NEW). Returns true when the chunk was consumed.
 */
static bool wd_comp_sync2_hdr_only(struct wd_comp_sess *sess,
				   struct wd_comp_req *strm_req,
				   __u32 *total_avail_in, __u32 *consumed)
{
	if (strm_req->status != WD_EAGAIN ||
	    sess->stream_pos != WD_COMP_STREAM_NEW)
		return false;

	strm_req->src += strm_req->src_len;
	*total_avail_in -= strm_req->src_len;
	*consumed += strm_req->src_len;

	return true;
}

static int wd_do_comp_strm_internal(handle_t h_sess, struct wd_comp_req *req,
				    bool allow_zero_dst, bool allow_zero_src);

int wd_do_comp_sync2(handle_t h_sess, struct wd_comp_req *req)
{
	struct wd_comp_sess *sess = (struct wd_comp_sess *)h_sess;
	struct wd_comp_req strm_req;
	__u32 total_avail_out;
	__u32 total_avail_in;
	__u32 consumed = 0;
	int ret;

	ret = wd_comp_check_params(sess, req, CTX_MODE_SYNC, false);
	if (unlikely(ret))
		return ret;

	if (unlikely(!req->src_len)) {
		WD_ERR("invalid: req src_len is 0!\n");
		return -WD_EINVAL;
	}

	total_avail_in = req->src_len;
	total_avail_out = req->dst_len;
	/* strm_req and req share the same src and dst buffer */
	memcpy(&strm_req, req, sizeof(struct wd_comp_req));
	req->dst_len = 0;
	strm_req.last = 0;

	for (;;) {
		wd_comp_sync2_prepare(req, &strm_req, total_avail_in,
				      total_avail_out);
		ret = wd_do_comp_strm_internal(h_sess, &strm_req, false, true);
		if (unlikely(ret < 0 || strm_req.status == WD_IN_EPARA)) {
			req->status = strm_req.status;
			if (!ret)
				ret = -WD_EINVAL;

			WD_ERR("wd comp failed: ret = %d, status = %u!\n",
			       ret, strm_req.status);
			return ret;
		}

		/* Header-only chunk: consume it and keep processing. */
		if (wd_comp_sync2_hdr_only(sess, &strm_req, &total_avail_in,
					   &consumed)) {
			if (!total_avail_in) {
				req->status = WD_EAGAIN;
				req->src_len = consumed;
				return 0;
			}
			continue;
		}

		req->dst_len += strm_req.dst_len;
		strm_req.dst += strm_req.dst_len;
		total_avail_out -= strm_req.dst_len;
		strm_req.src += strm_req.src_len;
		total_avail_in -= strm_req.src_len;
		consumed += strm_req.src_len;

		if (sess->stream_pos == WD_COMP_STREAM_NEW)
			break;
	}

	req->src_len = consumed;
	req->status = 0;

	return 0;
}

static void wd_do_comp_strm_end_check(struct wd_comp_sess *sess,
				      struct wd_comp_req *req,
				      __u32 src_len)
{
	if (req->op_type == WD_DIR_COMPRESS && req->last == 1 &&
	    req->src_len == src_len && req->status == WD_SUCCESS)
		sess->stream_pos = WD_COMP_STREAM_NEW;
	else if (req->op_type == WD_DIR_DECOMPRESS &&
		 req->status == WD_STREAM_END) {
		sess->stream_pos = WD_COMP_STREAM_NEW;
		sess->hdr.flush_pending = false;
		sess->hdr.stripped = false;
		sess->hdr.cache_len = 0;
		memset(&sess->hdr.scan, 0, sizeof(sess->hdr.scan));
	}
}

/*
 * Strip the wrapper header on the first decompress packet so the driver
 * receives raw deflate. Returns 1 when the caller should return 0 with
 * EAGAIN, 0 to continue, or a negative error code.
 */
static int wd_comp_strm_strip_hdr(struct wd_comp_sess *sess,
				  struct wd_comp_req *req, __u32 *skip)
{
	int ret;

	if (sess->stream_pos != WD_COMP_STREAM_NEW || sess->hdr.stripped ||
	    req->op_type != WD_DIR_DECOMPRESS ||
	    (sess->alg_type != WD_ZLIB && sess->alg_type != WD_GZIP))
		return 0;

	ret = parse_comp_hdr(sess->alg_type, &sess->hdr, req->src,
			     req->src_len);
	if (ret < 0 && ret != -WD_EAGAIN)
		return ret;
	if (ret == -WD_EAGAIN) {
		req->dst_len = 0;
		req->status = WD_EAGAIN;
		return 1;
	}

	*skip = (__u32)ret;
	if (*skip >= req->src_len) {
		sess->hdr.stripped = true;
		req->src_len = *skip;
		req->dst_len = 0;
		req->status = WD_EAGAIN;
		return 1;
	}

	return 0;
}

static int wd_do_comp_strm_internal(handle_t h_sess, struct wd_comp_req *req,
				    bool allow_zero_dst, bool allow_zero_src)
{
	struct wd_comp_sess *sess = (struct wd_comp_sess *)h_sess;
	struct wd_comp_msg msg = {0};
	__u32 src_len, skip = 0;
	int ret;

	ret = wd_comp_check_params(sess, req, CTX_MODE_SYNC, allow_zero_dst);
	if (unlikely(ret))
		return ret;

	if (unlikely(req->data_fmt > WD_FLAT_BUF)) {
		WD_ERR("invalid: data_fmt is %u!\n", req->data_fmt);
		return -WD_EINVAL;
	}

	/*
	 * gzip/zlib decompression does not accept a 0-length packet in any
	 * position (first/middle/tail). A 0-length call is only allowed to
	 * continue draining output the library already holds (flush_pending).
	 */
	if (unlikely(!req->src_len) && !allow_zero_src &&
	    req->op_type == WD_DIR_DECOMPRESS &&
	    (sess->alg_type == WD_ZLIB || sess->alg_type == WD_GZIP) &&
	    !sess->hdr.flush_pending) {
		WD_ERR("invalid: gzip/zlib decompress src_len is 0!\n");

		return -WD_EINVAL;
	}

	ret = wd_comp_strm_strip_hdr(sess, req, &skip);
	if (ret < 0)
		return ret;
	if (ret)
		return 0;

	/*
	 * No output space: only the wrapper header can be consumed. Report the
	 * header bytes as consumed so the caller makes progress, matching zlib
	 * inflate semantics. Mark it stripped so later calls skip it.
	 */
	if (unlikely(!req->dst_len) && allow_zero_dst) {
		if (skip) {
			sess->hdr.stripped = true;
			req->src_len = skip;
		} else {
			req->src_len = 0;
		}
		req->status = WD_EAGAIN;

		return 0;
	}

	/*
	 * Only a request that reaches the driver starts fresh input and
	 * invalidates the drain allowance. The early returns above leave the
	 * driver state untouched, so they must keep flush_pending as is.
	 */
	if (req->src_len)
		sess->hdr.flush_pending = false;

	fill_comp_msg(sess, &msg, req);
	msg.stream_pos = sess->stream_pos;
	msg.ctx_buf = sess->ctx_buf;
	msg.isize = sess->isize;
	msg.checksum = sess->checksum;
	/* fill true flag */
	msg.req.last = req->last;
	msg.stream_mode = WD_COMP_STATEFUL;

	if (skip) {
		msg.req.src += skip;
		msg.req.src_len -= skip;
	}

	src_len = req->src_len;
	ret = wd_comp_sync_job(sess, req, &msg);
	if (unlikely(ret))
		return ret;

	req->src_len = msg.in_cons + skip;
	req->dst_len = msg.produced;
	req->status = msg.req.status;
	sess->isize = msg.isize;
	sess->checksum = msg.checksum;

	sess->stream_pos = WD_COMP_STREAM_OLD;

	/*
	 * A 0-length call is only meaningful when the driver still holds
	 * output that can be drained without new input. Remember that state
	 * so such a continuation is not rejected as an empty packet.
	 */
	if (!allow_zero_src)
		sess->hdr.flush_pending = msg.out_pending;

	wd_do_comp_strm_end_check(sess, req, src_len);

	return 0;
}

int wd_do_comp_strm(handle_t h_sess, struct wd_comp_req *req)
{
	return wd_do_comp_strm_internal(h_sess, req, false, false);
}

/*
 * Internal entry for the zlib wrapper only: a zero output buffer is legal for
 * gzip/zlib inflate, because the wrapper header can still be consumed, which
 * matches zlib inflate semantics. The public wd_do_comp_strm() keeps rejecting
 * dst_len == 0 as an invalid request.
 */
int wd_do_comp_strm_wrapper(handle_t h_sess, struct wd_comp_req *req)
{
	struct wd_comp_sess *sess = (struct wd_comp_sess *)h_sess;
	bool allow_zero_dst;

	allow_zero_dst = sess && req &&
			 req->op_type == WD_DIR_DECOMPRESS &&
			 (sess->alg_type == WD_ZLIB ||
			  sess->alg_type == WD_GZIP);

	return wd_do_comp_strm_internal(h_sess, req, allow_zero_dst, false);
}

int wd_do_comp_async(handle_t h_sess, struct wd_comp_req *req)
{
	struct wd_ctx_config_internal *config = &wd_comp_setting.config;
	struct wd_comp_sess *sess = (struct wd_comp_sess *)h_sess;
	handle_t h_sched_ctx = wd_comp_setting.sched.h_sched_ctx;
	struct wd_ctx_internal *ctx;
	struct wd_comp_msg *msg;
	int tag, ret;
	__u32 idx;

	ret = wd_comp_check_params(sess, req, CTX_MODE_ASYNC, false);
	if (unlikely(ret))
		return ret;

	if (unlikely(!req->src_len)) {
		WD_ERR("invalid: req src_len is 0!\n");
		return -WD_EINVAL;
	}

	ret = wd_check_stateless_decomp_src(sess, req);
	if (unlikely(ret))
		return ret;

	idx = wd_comp_setting.sched.pick_next_ctx(h_sched_ctx,
						  sess->sched_key,
						  CTX_MODE_ASYNC);
	ret = wd_check_ctx(config, CTX_MODE_ASYNC, idx);
	if (unlikely(ret))
		return ret;

	ctx = config->ctxs + idx;

	tag = wd_get_msg_from_pool(&wd_comp_setting.pool, idx, (void **)&msg);
	if (unlikely(tag < 0)) {
		WD_ERR("failed to get msg from pool!\n");
		return -WD_EBUSY;
	}
	fill_comp_msg(sess, msg, req);
	msg->tag = tag;
	msg->stream_mode = WD_COMP_STATELESS;

	ret = ctx->drv->send(ctx->ctx, msg);
	if (unlikely(ret < 0)) {
		if (ret != -WD_EBUSY)
			WD_ERR("wd comp send error, ret = %d!\n", ret);

		goto fail_with_msg;
	}

	wd_dfx_msg_cnt(config, WD_CTX_CNT_NUM, idx);

	return 0;

fail_with_msg:
	wd_put_msg_to_pool(&wd_comp_setting.pool, idx, msg->tag);

	return ret;
}

int wd_comp_poll(__u32 expt, __u32 *count)
{
	handle_t h_sched_ctx;
	struct wd_sched *sched;

	if (unlikely(!count)) {
		WD_ERR("invalid: comp poll count is NULL!\n");
		return -WD_EINVAL;
	}

	h_sched_ctx = wd_comp_setting.sched.h_sched_ctx;
	sched = &wd_comp_setting.sched;

	return sched->poll_policy(h_sched_ctx, expt, count);
}

static const struct wd_config_variable table = {
	.name = "WD_COMP_CTX_NUM",
	.def_val = "sync-comp:1@0,sync-decomp:1@0,async-comp:1@0,async-decomp:1@0",
	.parse_fn = wd_parse_ctx_num
};

static const struct wd_alg_ops wd_comp_ops = {
	.alg_name = "zlib",
	.op_type_num = 2,
	.alg_init = wd_comp_init,
	.alg_uninit = wd_comp_uninit,
	.alg_poll_ctx = wd_comp_poll_ctx
};

int wd_comp_env_init(struct wd_sched *sched)
{
	wd_comp_env_config.sched = sched;

	return wd_alg_env_init(&wd_comp_env_config, &table,
			       &wd_comp_ops, 1, NULL);
}

void wd_comp_env_uninit(void)
{
	wd_alg_env_uninit(&wd_comp_env_config, &wd_comp_ops);
}

int wd_comp_ctx_num_init(__u32 node, __u32 type, __u32 num, __u8 mode)
{
	struct wd_ctx_attr ctx_attr;
	int ret;

	if (type >= WD_DIR_MAX) {
		WD_ERR("invalid: op_type is %u!\n", type);
		return -WD_EINVAL;
	}

	ret = wd_set_ctx_attr(&ctx_attr, node, type, mode, num);
	if (ret)
		return ret;

	return wd_alg_env_init(&wd_comp_env_config, &table,
			       &wd_comp_ops, 1, &ctx_attr);
}

void wd_comp_ctx_num_uninit(void)
{
	wd_alg_env_uninit(&wd_comp_env_config, &wd_comp_ops);
}

int wd_comp_get_env_param(__u32 node, __u32 type, __u32 mode,
			  __u32 *num, __u8 *is_enable)
{
	struct wd_ctx_attr ctx_attr;
	int ret;

	if (!num || !is_enable) {
		WD_ERR("invalid: num or is_enable is NULL!\n");
		return -WD_EINVAL;
	}

	if (type >= WD_DIR_MAX) {
		WD_ERR("invalid: op_type is %u!\n", type);
		return -WD_EINVAL;
	}

	ret = wd_set_ctx_attr(&ctx_attr, node, type, mode, 0);
	if (ret)
		return ret;

	return wd_alg_get_env_param(&wd_comp_env_config,
				    ctx_attr, num, is_enable);
}
