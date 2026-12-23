// abi_table.c - the pin_abi v1 table (host core). GPL-2.0-or-later.
// Moved from the Pi kernel's abi.c (December 2026, PLATFORM_PORTING.md 3.2): the
// slot layout is platform independent; every entry is a platform hook (abi_table.h).
// pin_abi.h is append-only: add new entries at the end of ext[] and bump ABI_V1_EXT.
#include <stdint.h>
#include "abi_table.h"

long a_ext_denied(void) { return PIN_E_ACCES; }
long a_ext_nosys(void) { return PIN_E_NOSYS; }

#if USE_AUDIO
#define AX_ENTRY(f) (void *)(f)
#else
#define AX_ENTRY(f) (void *)a_ext_nosys
#endif
_Static_assert(PIN_ABI_SIZE_1_0 == 16 + 8 * 98, "kernel pin_abi.h: the rc7 layout + ext[] (see its KERNEL COPY note)");

// -------------------------------------------------------------- table ---
static const struct { struct pin_abi t; void *ext[ABI_V1_EXT]; } abi_v1x = { .t = {
    .abi_major = 1, .abi_minor = PIN_ABI_MINOR, .size = sizeof(struct pin_abi) + 8 * ABI_V1_EXT,
    .sys_log = a_sys_log, .sys_exit = a_sys_exit, .sys_info = a_sys_info, .sys_yield = a_sys_yield,
    .mem_region = a_mem_region, .mem_cache_clean = a_cache_clean,
    .mem_cache_invalidate = a_cache_inval, .mem_icache_sync = a_icache_sync,
    .gpu_get_param = a_gpu_get_param, .gpu_bo_create = a_gpu_bo_create, .gpu_bo_free = a_gpu_bo_free,
    .gpu_bo_info = a_gpu_bo_info, .gpu_submit_cl = a_gpu_submit_cl, .gpu_submit_tfu = a_gpu_submit_tfu,
    .gpu_submit_csd = a_gpu_submit_csd, .gpu_wait = a_gpu_wait, .gpu_wait_bo = a_gpu_wait_bo,
    .display_info = a_display_info, .display_commit = a_display_commit, .display_wait_vsync = a_display_wait_vsync,
    .event_poll = a_event_poll, .input_keys = a_input_keys,
    .fs_open = a_fs_open, .fs_read = a_fs_read, .fs_write = a_fs_write, .fs_seek = a_fs_seek,
    .fs_sync = a_fs_sync, .fs_close = a_fs_close, .fs_readdir = a_fs_readdir, .fs_stat = a_fs_stat,
    .fs_rename = a_fs_rename, .fs_remove = a_fs_remove, .fs_mkdir = a_fs_mkdir, .fs_info = a_fs_info,
    .time_us = a_time_us, .time_utc = a_time_utc, .time_sleep_us = a_time_sleep_us,
    .audio_open = a_audio_open, .audio_write = a_audio_write, .audio_queued = a_audio_queued,
    .audio_close = a_audio_close,
    .sys_permissions = a_sys_permissions,
    .card_info = a_card_info, .card_format = a_card_format, .card_adopt = a_card_adopt,
    .app_scan = a_app_scan, .app_launch = a_app_launch, .app_suspended = a_app_suspended,
    .app_resume = a_app_resume, .app_quit_suspended = a_app_quit_suspended,
    .net_info = a_net_info, .net_resolve_start = a_net_resolve_start, .net_resolve_result = a_net_resolve_result,
    .net_resolve_cancel = a_net_resolve_cancel, .net_tcp_connect = a_net_tcp_connect, .net_state = a_net_state,
    .net_send = a_net_send, .net_send_space = a_net_send_space, .net_recv = a_net_recv,
    .net_recv_avail = a_net_recv_avail, .net_close = a_net_close, .net_abort = a_net_abort,
    .net_udp_open = a_net_udp_open, .net_udp_sendto = a_net_udp_sendto, .net_udp_recvfrom = a_net_udp_recvfrom,
    .sys_setting_get = a_sys_setting_get, .sys_setting_set = a_sys_setting_set,
    .sys_reboot = a_sys_reboot, .time_set_utc = a_time_set_utc,
    .overlay_set = a_overlay_set, .overlay_update = a_overlay_update, .overlay_slot_image = a_overlay_slot_image,
    .input_pad = a_input_pad,                                                   // rc4
    .remote_status = a_remote_status, .remote_set_enabled = a_remote_set_enabled,  // rc5 (agent E)
    .remote_client = a_remote_client, .remote_revoke = a_remote_revoke,
    .sys_open_page = a_sys_open_page,
    // rc7
    .suspend_mode = a_suspend_mode, .suspend_write = a_suspend_write, .suspend_thumb = a_suspend_thumb,
    .suspend_done = a_suspend_done, .suspend_read = a_suspend_read, .suspend_info = a_suspend_info,
    .app_suspend_list = a_app_suspend_list, .app_resume_id = a_app_resume_id,
    .app_suspend_delete = a_app_suspend_delete, .app_suspend_import = a_app_suspend_import,
    .sys_random = a_sys_random,
    .storage_device = a_storage_device, .app_usage = a_app_usage, .app_uninstall = a_app_uninstall,
    .app_move = a_app_move, .app_clear_saves = a_app_clear_saves, .job_status = a_job_status,
    .input_last_device = a_input_last_device,
    .screensaver_run = a_screensaver_run, .screensaver_inhibit = a_screensaver_inhibit,
#ifdef PIN_REQUEST_CHECK
    .sys_request_quit = a_sys_request_quit, .sys_request_suspend = a_sys_request_suspend,
#endif
}, .ext = {
    (void *)a_theme_get,                      //  98 theme_get (any program)
    (void *)a_ext_denied,                     //  99 micro_badge: microapps only (guest.c)
    (void *)a_ext_denied,                     // 100 micro_notify_at: microapps only
    (void *)a_ext_denied,                     // 101 micro_background: background instances only (bgsched.c)
    (void *)a_toast,                          // 102 toast
    (void *)a_route_take,                     // 103 route_take: shells
    (void *)vinput_abi_create,                // 104..107 virtual input ("input.inject" checked inside)
    (void *)vinput_abi_push,
    (void *)vinput_abi_release,
    (void *)vinput_abi_destroy,
    (void *)a_req_quit,                       // 108 sys_request_quit
    (void *)a_req_suspend,                    // 109 sys_request_suspend
    (void *)a_sys_loading,                    // 110 sys_loading: the app watcher (watch.c)
    (void *)a_app_suspend_to_card,            // 111 app_suspend_to_card (loader.c)
    (void *)pointer_abi_show,                 // 112..115 the OS pointer (agent F, docs/pointer.md)
    (void *)pointer_abi_set_pos,
    (void *)pointer_abi_get,
    (void *)pointer_abi_config,
#if USE_VDEC
    (void *)a_vdec_open,                      // 116..119 vdec_open/close/submit/poll: agent H (src/kernel/vdec)
    (void *)a_vdec_close,
    (void *)a_vdec_submit,
    (void *)a_vdec_poll,
#else
    (void *)a_ext_nosys,                      // 116..119 vdec_*: kernels built without USE_VDEC
    (void *)a_ext_nosys,
    (void *)a_ext_nosys,
    (void *)a_ext_nosys,
#endif
    (void *)a_net_udp_set_queue,              // 120..122 UDP deep queues (net)
    (void *)a_net_udp_recv_batch,
    (void *)a_net_udp_stats,
    (void *)a_aac_open,                       // 123..126 aac_open/decode/reset/close (rc10, aacdec.c)
    (void *)a_aac_decode,
    (void *)a_aac_reset,
    (void *)a_aac_close,
    AX_ENTRY(a_ax_sound_load),                // 127..140 sounds / voices / streams (rc11, audio.c; agent H)
    AX_ENTRY(a_ax_sound_load_file),
    AX_ENTRY(a_ax_sound_free),
    AX_ENTRY(a_ax_play),
    AX_ENTRY(a_ax_stream_create),
    AX_ENTRY(a_ax_stream_write),
    AX_ENTRY(a_ax_stream_queued),
    AX_ENTRY(a_ax_stream_end),
    AX_ENTRY(a_ax_stream_flush),
    AX_ENTRY(a_ax_stream_play_buffer),
    AX_ENTRY(a_ax_voice_ctl),
    AX_ENTRY(a_ax_voice_state),
    AX_ENTRY(a_ax_voice_destroy),
    AX_ENTRY(a_ax_stream_mark),
    (void *)a_media_session_update,           // 141..145 the OS media session (rc12, media.c; agent H)
    (void *)a_media_session_end,
    (void *)a_media_session_get,
    (void *)a_media_command,
    (void *)a_media_command_take,
    (void *)a_storage_migration_plan,       // 146..148 confirmed migration, both privileges
    (void *)a_storage_migration_start,
    (void *)a_storage_migration_status,
    AX_ENTRY(a_ax_group_set),               // 149 per-program audio groups (rc14)
    (void *)a_input_player,                 // 150 foreground assigned-player input (rc15)
    (void *)a_audio_viz_read,               // 151 music visualiser spectrum + waveform (rc18)
} };

const struct pin_abi *abi_v1_base(void) { return &abi_v1x.t; }

// Every released major stays here forever (PLATFORM_PLAN.md 6a).
const struct pin_abi *abi_get_table(uint32_t major, uint32_t min_size)
{
    if (major == 1 && min_size <= sizeof abi_v1x) return plat_abi_v1_table(&abi_v1x.t);
    return 0;
}
