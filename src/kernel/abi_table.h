// abi_table.h - the pin_abi v1 table (host core): its size and the entries a
// platform implements. GPL-2.0-or-later.
//
// abi_table.c owns the table: slot order, the frozen base98 and the ext[] appends
// (98..). pin_abi.h is append-only: never reorder or renumber a slot. Each entry
// below is a platform hook (pi400: src/kernel/abi.c; docs/PLATFORM_PORTING.md 4.2).
// An entry a platform cannot serve returns PIN_E_NOSYS (or PIN_E_ACCES for a gate).
//
// Build switches the table reads (platform build flags, as before the move):
//   USE_AUDIO=1  the a_ax_* entries exist (else those slots return PIN_E_NOSYS)
//   USE_VDEC=1   the a_vdec_* entries exist (else PIN_E_NOSYS)
#ifndef PIN_ABI_TABLE_H
#define PIN_ABI_TABLE_H
#include <stddef.h>
#include <stdint.h>
#include "pin_abi.h"

#define ABI_V1_EXT 54                       // ext[] slots after the frozen base98: 98..151

// The v1 table exactly as the core built it (no platform wrapping).
const struct pin_abi *abi_v1_base(void);
// What pin_boot.get_abi(1, size) returns: the base table through plat_abi_v1_table.
const struct pin_abi *abi_get_table(uint32_t major, uint32_t min_size);

// ---- platform hooks ----
// Return base, or a same-layout copy (pi400: the foreground-lock stubs under Duo).
const struct pin_abi *plat_abi_v1_table(const struct pin_abi *base);
// Shared slot fillers (abi_table.c): gates and absent features.
long a_ext_denied(void);                    // PIN_E_ACCES
long a_ext_nosys(void);                     // PIN_E_NOSYS

struct pin_aac_frame;
struct pin_aac_info;
struct pin_app_entry;
struct pin_app_usage;
struct pin_audio_config;
struct pin_audio_fmt;
struct pin_audio_viz;
struct pin_bo;
struct pin_card_info;
struct pin_dirent;
struct pin_display_info;
struct pin_event;
struct pin_fs_info;
struct pin_job_status;
struct pin_media_cmd;
struct pin_media_info;
struct pin_media_status;
struct pin_mem_region;
struct pin_net_info;
struct pin_overlay_item;
struct pin_pad_state;
struct pin_plane;
struct pin_player_state;
struct pin_pointer_config;
struct pin_pointer_state;
struct pin_remote_client;
struct pin_remote_status;
struct pin_stat;
struct pin_storage_device;
struct pin_storage_migration;
struct pin_stream_cfg;
struct pin_suspend_entry;
struct pin_suspend_info;
struct pin_sys_info;
struct pin_v3d_submit_cl;
struct pin_v3d_submit_csd;
struct pin_v3d_submit_tfu;
struct pin_vdec_job;
struct pin_voice_cfg;
struct pin_voice_state;

// Table entries, in slot order (the platform defines each one).
void a_sys_log(int level, const char *msg, size_t len);
void __attribute__((noreturn)) a_sys_exit(int code);
int a_sys_info(struct pin_sys_info *o);
void a_sys_yield(void);
int a_mem_region(uint32_t which, struct pin_mem_region *o);
void a_cache_clean(const void *a, size_t n);
void a_cache_inval(void *a, size_t n);
void a_icache_sync(const void *a, size_t n);
int a_gpu_get_param(uint32_t param, uint64_t *v);
int a_gpu_bo_create(uint64_t size, uint32_t flags, struct pin_bo *o);
int a_gpu_bo_free(uint32_t h);
int a_gpu_bo_info(uint32_t h, struct pin_bo *o);
int64_t a_gpu_submit_cl(const struct pin_v3d_submit_cl *s);
int64_t a_gpu_submit_tfu(const struct pin_v3d_submit_tfu *s);
int64_t a_gpu_submit_csd(const struct pin_v3d_submit_csd *s);
int a_gpu_wait(int64_t fence,uint64_t timeout_us);
int a_gpu_wait_bo(uint32_t h, uint64_t timeout_us);
int a_display_info(struct pin_display_info *o);
int a_display_commit(const struct pin_plane *planes, uint32_t count, uint32_t flags);
int a_display_wait_vsync(uint64_t *count);
int a_event_poll(struct pin_event *out, uint32_t max);
int a_input_keys(uint8_t state[32]);
int a_fs_open(uint32_t root, const char *path, uint32_t flags);
int64_t a_fs_read(int fd, void *buf, uint64_t len);
int64_t a_fs_write(int fd, const void *buf, uint64_t len);
int64_t a_fs_seek(int fd, int64_t off, int whence);
int a_fs_sync(int fd);
int a_fs_close(int fd);
int a_fs_readdir(int fd, struct pin_dirent *o);
int a_fs_stat(uint32_t root, const char *path, struct pin_stat *o);
int a_fs_rename(uint32_t root, const char *from, const char *to);
int a_fs_remove(uint32_t root, const char *path);
int a_fs_mkdir(uint32_t root, const char *path);
int a_fs_info(uint32_t root, struct pin_fs_info *o);
uint64_t a_time_us(void);
int a_time_utc(int64_t *us);
void a_time_sleep_us(uint64_t us);
int a_audio_open(struct pin_audio_config *c);
int a_audio_write(const void *f, uint32_t n);
int a_audio_queued(void);
int a_audio_close(void);
uint64_t a_sys_permissions(void);
int a_card_info(struct pin_card_info *o);
int a_card_format(uint32_t flags);
int a_card_adopt(uint32_t flags);
int a_app_scan(struct pin_app_entry *out, uint32_t max, uint32_t first);
int a_app_launch(const char *id, const char *args, uint32_t flags);
int a_app_suspended(char id[65]);
int a_app_resume(void);
int a_app_quit_suspended(uint32_t grace_ms);
int a_net_info(struct pin_net_info *o);
int a_net_resolve_start(const char *n);
int a_net_resolve_result(int h, uint32_t *ip);
void a_net_resolve_cancel(int h);
int a_net_tcp_connect(uint32_t ip, uint16_t port);
int a_net_state(int h);
int64_t a_net_send(int h, const void *b, uint64_t n);
int64_t a_net_send_space(int h);
int64_t a_net_recv(int h, void *b, uint64_t n);
int64_t a_net_recv_avail(int h);
int a_net_close(int h);
int a_net_abort(int h);
int a_net_udp_open(uint16_t port);
int64_t a_net_udp_sendto(int h, uint32_t ip, uint16_t port, const void *b, uint64_t n);
int64_t a_net_udp_recvfrom(int h, void *b, uint64_t n, uint32_t *ip, uint16_t *port);
int a_sys_setting_get(const char *key, char *value, uint32_t cap);
int a_sys_setting_set(const char *key, const char *value);
void __attribute__((noreturn)) a_sys_reboot(uint32_t how);
int a_time_set_utc(int64_t unix_us, int quality);
int a_overlay_set(const char *title, const struct pin_overlay_item *items, uint32_t count);
int a_overlay_update(const struct pin_overlay_item *item);
int a_overlay_slot_image(uint32_t item_id, uint32_t slot, const void *px, uint32_t w, uint32_t h, uint32_t stride);
int a_input_pad(uint32_t slot, struct pin_pad_state *o);
int a_remote_status(struct pin_remote_status *o);
int a_remote_set_enabled(uint32_t on);
int a_remote_client(uint32_t i, struct pin_remote_client *o);
int a_remote_revoke(const char *id);
int a_sys_open_page(uint32_t page);
int a_suspend_mode(uint32_t m, uint32_t f);
int64_t a_suspend_write(const void *b, uint64_t n);
int a_suspend_thumb(const void *x, uint32_t w, uint32_t h, uint32_t st);
int a_suspend_done(int st);
int64_t a_suspend_read(void *b, uint64_t n, uint64_t off);
int a_suspend_info(struct pin_suspend_info *o);
int a_app_suspend_list(struct pin_suspend_entry *o, uint32_t max, uint32_t first);
int a_app_resume_id(const char *id);
int a_app_suspend_delete(const char *id);
int a_app_suspend_import(const char *id);
int a_sys_random(void *buf, uint32_t n);
int a_storage_device(uint32_t i, struct pin_storage_device *o);
int a_app_usage(const char *id, struct pin_app_usage *o);
int a_app_uninstall(const char *id, uint32_t f);
int a_app_move(const char *id, uint32_t d);
int a_app_clear_saves(const char *id);
int a_job_status(struct pin_job_status *o);
int a_input_last_device(int32_t *pad_kind);
int a_screensaver_run(const char *id);
int a_screensaver_inhibit(uint32_t on);
#ifdef PIN_REQUEST_CHECK
int a_sys_request_quit(uint32_t flags);
int a_sys_request_suspend(uint32_t flags);
#endif
int a_theme_get(void *t);
int a_toast(const void *t);
int a_route_take(char *route, uint32_t rn, char *arg, uint32_t an);
int vinput_abi_create(const void *desc);
int vinput_abi_push(int h, const void *ev, uint32_t n);
int vinput_abi_release(int h);
int vinput_abi_destroy(int h);
int a_req_quit(uint32_t flags);
int a_req_suspend(uint32_t flags);
int a_sys_loading(uint32_t ms);
int a_app_suspend_to_card(void);
int pointer_abi_show(uint32_t on);
int pointer_abi_set_pos(int32_t x, int32_t y);
int pointer_abi_get(struct pin_pointer_state *out);
int pointer_abi_config(const struct pin_pointer_config *c);
int64_t a_net_udp_set_queue(int h, uint32_t d);
int64_t a_net_udp_recv_batch(int h, void *m, uint32_t n);
int a_net_udp_stats(int h, void *o);
int a_aac_open(const void *asc, uint32_t n, uint32_t flags, struct pin_aac_info *i);
int64_t a_aac_decode(int h, const void *pk, uint32_t n, void *pcm, uint32_t cap, struct pin_aac_frame *o);
int a_aac_reset(int h);
int a_aac_close(int h);
int a_media_session_update(const struct pin_media_info *in);
int a_media_session_end(void);
int a_media_session_get(uint32_t which, struct pin_media_status *out);
int a_media_command(uint32_t cmd, int64_t arg, const void *data, uint32_t len);
int a_media_command_take(struct pin_media_cmd *out, void *data, uint32_t cap);
int a_storage_migration_plan(uint32_t options, struct pin_storage_migration *out);
int a_storage_migration_start(uint64_t token, uint32_t flags);
int a_storage_migration_status(struct pin_storage_migration *out);
int a_input_player(uint32_t player, struct pin_player_state *out);
int a_audio_viz_read(struct pin_audio_viz *out);
#if USE_AUDIO
int a_ax_sound_load(const void *pcm, uint32_t bytes, const struct pin_audio_fmt *f);
int a_ax_sound_load_file(const char *path, uint32_t flags);
int a_ax_sound_free(int s);
int a_ax_play(int s, const struct pin_voice_cfg *c);
int a_ax_stream_create(const struct pin_stream_cfg *c);
int64_t a_ax_stream_write(int v, const void *d, uint32_t n);
int64_t a_ax_stream_queued(int v);
int a_ax_stream_end(int v);
int a_ax_stream_flush(int v);
int a_ax_stream_play_buffer(const void *d, uint32_t n, const struct pin_audio_fmt *f, const struct pin_voice_cfg *c);
int a_ax_voice_ctl(int v, uint32_t op, int32_t value, uint32_t ramp_ms);
int a_ax_voice_state(int v, struct pin_voice_state *o);
int a_ax_voice_destroy(int v);
int a_ax_stream_mark(int v, uint32_t kind, uint32_t id);
int a_ax_group_set(uint32_t group, uint32_t op, int32_t value, uint32_t ms);
#endif
#if USE_VDEC
int a_vdec_open(uint32_t codec, uint32_t w, uint32_t h);
int a_vdec_close(void);
int a_vdec_submit(const struct pin_vdec_job *j);
int a_vdec_poll(uint32_t *p1, uint32_t *p2);
#endif
#endif
