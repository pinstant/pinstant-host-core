// pin_plat.h - the platform hook header of the host core. GPL-2.0-or-later.
//
// Core code never names a platform's own headers. A core file that needs platform
// services asks for its hook group and includes this header:
//
//     #define PIN_PLAT_LOADER
//     #include "pin_plat.h"
//
// Each platform supplies "plat.h" on its include path (pi400: src/kernel/plat.h).
// For every PIN_PLAT_<group> defined when it is included, plat.h must declare that
// group's hooks: the functions and data below, plus the inline helpers and macros
// the core uses from them (spinlocks spin_lock_irqsave/L_*, P(), the program-slot
// constants, the storage st_* helpers and their types). plat.h has no include guard
// of its own; guard each group (PIN_PLAT_<group>_DONE) so a second request is free.
//
// The lists are the link-level contract today: every name a core object takes from
// the Pi platform (llvm-nm on a pi400 build, December 2026). They are names, not yet
// one prototype per hook: the prototypes are the Pi headers plat.h includes. The
// abstract plat_* interface in docs/PLATFORM_PORTING.md 4.2 is what these will narrow
// to; until then a new platform may implement a group with PIN_E_NOSYS stubs.
//
// The ABI table's entries are their own hook list: abi_table.h.
//
// Groups and their hooks:
//   PIN_PLAT_LOADER (+ PIN_PLAT_LOADER_INT: the GPU BO type)  (loader.c, 91):
//     abi_display_owned abi_display_park abi_display_restore abi_display_save_and_release
//     abi_display_unpark abi_event_push abi_prog_init abi_prog_time_us
//     abi_teardown abi_vblanks applife_quit_check applife_suspend_check applife_switch_plan
//     applife_switch_would_ask appthreads_pause appthreads_quiesced appthreads_resume
//     appthreads_stop appthreads_suspendable artcache_game_quit ax_owner_filter ax_owner_hold
//     dbg_log duo_abort duo_active duo_begin duo_is duo_prepare duo_primary_done duo_stacked
//     engset_load engset_load_ex fg_enter fg_wait_begin guest_get_abi guest_hide guest_home
//     guest_micro_running guest_panel_pending guest_tab_full guest_tab_parked
//     guest_tab_player guest_tab_unfocus launch_cover_abort launch_cover_begin
//     launch_cover_resume liverun_allow liverun_can liverun_drop liverun_enter liverun_game
//     liverun_is liverun_quit liverun_request liverun_to_front liverun_wanted
//     liveview_capture mmu_track_reset osk_ov_owner_gone pointer_owner_gone
//     safestop_game_exited safestop_game_frozen safestop_pause_point scrsave_running
//     scrsave_shell_gone scrsave_wake_home smp_fg_hop spin_fg_core st_busy_tick st_log
//     st_mkdir_p st_ms st_read_file suspend_delete suspend_exists suspend_key suspend_latest
//     suspend_persist suspend_restore suspend_room sysui_active sysui_overlay_close
//     sysui_overlay_open_quit sysui_overlay_toggle toast_home vinput_owner_gone watch_enter
//     watch_handle_hung watch_leave watch_pause_point watch_resume_ctx
//   PIN_PLAT_CARTFS  (cartfs.c, 7):
//     st_busy_tick st_exists st_log st_mkdir_p st_read_file st_rm_rf st_write_atomic
//   PIN_PLAT_GAMES  (games.c, 14):
//     st_busy_tick st_exists st_install_yield st_log st_mkdir_p st_read_file st_rm_rf
//     st_set_busy_text st_set_progress st_us st_wall_time st_write_atomic storage_installing
//     storage_mounted
//   PIN_PLAT_HOSTMOD  (hostmod.c, 2):
//     st_log st_ms
//   PIN_PLAT_PLATSET  (platset.c, 7):
//     abi_caller_reboot clockgov_status perfboot_path_changed st_exists
//     st_read_file st_write_atomic sysdrive_mounted
//   PIN_PLAT_ABI_CORE  (abi_core.c, 4 + st_log): real prototypes, declared in abi_core.h:
//     plat_abi_caller plat_fs_root_ready plat_fs_root_dir plat_abi_side
//     (and st_log). abi_get_abi, abi_caller_has, abi_mkpath and the gates are core now.
//   PIN_PLAT_SHELLBOOT  (shellboot.c, 5):
//     st_ms st_read_file storage_mounted sysboot_log sysboot_logq
//   PIN_PLAT_KTLS  (net/ktls.c, 3):
//     rng_read st_read_file st_wall_time
//   PIN_PLAT_NET_ABI (+ PIN_PLAT_NET_GUARD: the net lock)  (net/net_abi.c, 12):
//     chore_core_id chore_moved chore_status_read genet_get_stats net_poll net_rx_service
//     net_status spin_held_by_me spin_live spin_lock spin_locks spin_unlock
//   PIN_PLAT_NETTIME  (net/nettime.c, 9):
//     net_log net_now_ms net_rand net_resolve_async net_status st_set_wall_time st_wall_time
//     sysdrive_mounted sysupdate_store_url
//   PIN_PLAT_REMOTE  (net/remote.c, 134):
//     audio_capture_info audio_capture_read audio_capture_start audio_capture_stop
//     audio_filter_debug_owner ax_filter_bench ax_filter_info ax_filter_set_ramp
//     ax_filter_tune ax_owner_filter ax_owner_filter_exempt ax_owner_filter_mode
//     bgsched_perf_json bt_device_action bt_devices bt_devices_notice bt_devices_scan
//     bt_devices_scanning bts_addr_parse bts_addr_str chore_core_id chore_moved dbg_alert
//     dbg_log dbg_log2 dbg_pin devmode_choice devmode_effective duo_json fg_calls fg_json
//     fgwork_cancel fgwork_done fgwork_post games_install_inbox_async
//     guest_theme_path_changed hidkeys_report hvs_frame_stats hvs_output hvs_planes
//     hvs_screen_size input_physical_idle_ms klog_head klog_prev_info klog_prev_read
//     klog_read klog_tail liverun_perf_json mbox_bufs mbox_call mbox_get_clock mbox_get_temp
//     mbox_get_throttled net_ip_str net_is_local_subnet net_mdns_set_hostname net_now_ms
//     net_status os_settings_devmode_hint perf_overlay_cost pi_kernel_build pi_reboot
//     pointer_remote safestop_request_stop scrsave_running scrsave_running_id
//     scrsave_wake_any sdmigrate_active smp_drain smp_fg_json spin_fg_core spin_held_by_me
//     spin_live spin_lock spin_locks spin_trylock spin_unlock spin_wrong_core st_read_file
//     storage_info storage_state sysboot_confirm sysboot_mark_remote_tryboot
//     sysboot_os_replaced sysdrive_generation sysdrive_io_stats sysdrive_mounted
//     sysdrive_prefer_writes sysdrive_write_lost sysdrive_write_pending sysui_active
//     sysui_overlay_close sysui_overlay_open_remote udpsink_poll udpsink_report udpsink_start
//     udpsink_stop usbhid_unread v3d_jobs_json v3d_perf_json view_account_begin
//     view_account_consume view_account_key_json view_account_origin view_account_wipe
//     view_audio_busy view_audio_close view_audio_frame view_audio_hello view_audio_msg
//     view_audio_open view_audio_sent view_audio_stalled view_audio_work view_busy view_close
//     view_frame view_hello view_input_reset view_msg view_open view_page view_sent
//     view_snapshot_copy view_work vinput_remote_kbd vinput_remote_mouse vinput_remote_pad
//     vinput_remote_release xfer_follow_install xfer_new_id xfer_pkg_app xfer_report
//     xfer_set_app
// nsock.c and store_transport.h need no group: the net driver they call is the core
// contract src/net/net.h (genet/Wi-Fi on the Pi), which the platform implements.
#include "plat.h"
