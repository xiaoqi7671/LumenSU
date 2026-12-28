use std::{
    fs::File,
    io::Write,
    os::fd::{AsRawFd, OwnedFd},
    process::{Child, Command},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use libc::_exit;
use log::{error, info, warn};
use prop_rs_android::{resetprop::ResetProp, sys_prop};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{MemfdFlags, Timespec, memfd_create},
    io::{Errno, FdFlags, fcntl_getfd, fcntl_setfd, read},
    pipe::{PipeFlags, pipe_with},
    process::chdir,
};

use crate::{
    assets, defs,
    init_event::{on_boot_completed, on_post_fs_data, on_services, run_stage},
    ksucalls,
    module::ScriptWait,
    utils::{self, switch_mnt_ns},
};

const WAITSYS_FD_ENV: &str = "KSU_WAITSYS_FD";

struct Waitsys {
    child: Child,
    read_fd: OwnedFd,
}

impl Waitsys {
    fn spawn() -> Result<Self> {
        let waitsys = assets::get_asset_data("waitsys").context("waitsys is not embedded")?;
        let executable_fd = memfd_create("waitsys", MemfdFlags::CLOEXEC)
            .context("failed to create waitsys memfd")?;
        let mut executable = File::from(executable_fd);
        executable
            .write_all(&waitsys)
            .context("failed to write waitsys to memfd")?;

        let (read_fd, write_fd) =
            pipe_with(PipeFlags::CLOEXEC).context("failed to create waitsys pipe")?;
        fcntl_setfd(
            &write_fd,
            fcntl_getfd(&write_fd).context("get write_fd flags")? & !FdFlags::CLOEXEC,
        )
        .context("set write_fd flags")?;

        let mut cmd = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
        cmd.env(WAITSYS_FD_ENV, format!("{}", write_fd.as_raw_fd()));
        let child = cmd.spawn()?;

        drop(write_fd);
        drop(executable);
        Ok(Self { child, read_fd })
    }

    fn wait_for_signal(&self, expected: u8, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("timed out waiting for signal {expected}");
            }
            let remaining = Timespec::try_from(remaining)?;
            let mut poll_fd = [PollFd::new(&self.read_fd, PollFlags::IN)];
            let ready = match poll(&mut poll_fd, Some(&remaining)) {
                Err(Errno::INTR) => continue,
                result => result,
            }?;
            if ready == 0 {
                bail!("timed out waiting for signal {expected}");
            }

            let mut signal = [0_u8; 1];
            let bytes_read = match read(&self.read_fd, &mut signal) {
                Err(Errno::INTR) => continue,
                result => result,
            }?;
            ensure!(
                bytes_read == 1,
                "waitsys pipe closed before signal {expected}"
            );
            let signal = signal[0];
            ensure!(
                signal == expected,
                "unexpected waitsys signal {signal}, expected {expected}"
            );
            return Ok(());
        }
    }

    fn terminate(&mut self) -> Result<()> {
        self.child.kill().ok();
        self.child.wait().context("wait for waitsys")?;
        Ok(())
    }
}

impl Drop for Waitsys {
    fn drop(&mut self) {
        if let Err(error) = self.terminate() {
            warn!("failed to clean up waitsys: {error:#}");
        }
    }
}

fn terminate_waitsys(waitsys: &mut Option<Waitsys>) {
    if let Some(mut waitsys) = waitsys.take()
        && let Err(error) = waitsys.terminate()
    {
        warn!("failed to clean up waitsys: {error:#}");
    }
}

const fn resetprop() -> ResetProp {
    ResetProp {
        skip_svc: true,
        persistent: false,
        persist_only: false,
        verbose: false,
        show_context: false,
        rebuild: false,
    }
}

fn reset_boot_completed() -> Result<()> {
    sys_prop::init().context("Failed to initialize system property API")?;
    let rp = resetprop();
    // Set prop value to 0 in advance to ensure resetprop -w works
    info!("reset boot complete prop to 0");
    rp.set("sys.boot_completed", "0")
        .context("Failed to set sys.boot_completed to 0")?;
    // Avoid running into rescue party
    info!("reset rashrecovery prop to 0");
    rp.set("crashrecovery.rescue_boot_count", "0")
        .context("Failed to set crashrecovery.rescue_boot_count to 0")?;
    Ok(())
}

fn wait_for_boot_completed() -> Result<()> {
    sys_prop::init().context("Failed to initialize system property API")?;
    let rp = resetprop();
    info!("waiting for boot complete");
    rp.wait("sys.boot_completed", Some("0"), None)
        .context("wait for sys.boot_completed failed")?;
    Ok(())
}

/// The emulated soft reboot only cycles main-class services. Native services such as
/// keystore2 stay alive across `stop`/`start` and keep a binder proxy to the previous
/// system_server/PackageManager, so callers can no longer be resolved (for example
/// attestationApplicationId becomes UnknownPackage). Once the new framework is up,
/// restart keystore2 so it binds to the new PackageManager, matching a cold boot.
fn restart_keystore2() {
    info!("restarting keystore2 after soft reboot");
    match Command::new("setprop")
        .args(["ctl.restart", "keystore2"])
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => warn!("setprop ctl.restart keystore2 exited with {status}"),
        Err(e) => warn!("failed to restart keystore2: {e}"),
    }
}

const NS_LAST_PID_PATH: &str = "/proc/sys/kernel/ns_last_pid";
const PID_RESET_TARGET: &str = "1699";

/// Move the kernel's next-PID cursor back to the low range right before
/// services (zygote/system_server) are started again. A soft reboot keeps the
/// kernel alive, so without this the new processes would inherit the high PID
/// counter left by the previous userspace session.
fn reset_pid_counter_before_start() -> bool {
    match std::fs::read_to_string(NS_LAST_PID_PATH) {
        Ok(current) => match std::fs::write(NS_LAST_PID_PATH, format!("{PID_RESET_TARGET}\n")) {
            Ok(()) => {
                info!(
                    "reset ns_last_pid: {} -> {PID_RESET_TARGET}",
                    current.trim()
                );
                true
            }
            Err(e) => {
                info!("ns_last_pid not writable ({e}), skip PID reset");
                false
            }
        },
        Err(e) => {
            info!("ns_last_pid unavailable ({e}), skip PID reset");
            false
        }
    }
}

pub fn soft_reboot(no_pid_reset: bool) -> Result<()> {
    // check it avoid user click "soft_reboot" in manager when version mismatch
    if let Err(e) = ksucalls::ensure_uapi_version_matched() {
        error!("{e:#}, skip soft_reboot");
        return Ok(());
    }

    utils::daemonize_with(true, || -> Result<()> {
        switch_mnt_ns(1)?;
        chdir("/")?;
        Ok(())
    })?;

    info!("emulating soft_reboot!");
    if let Err(e) = reset_boot_completed() {
        warn!("reset boot completed failed: {e}");
    }
    if let Err(e) = crate::builtin_zygisk::shutdown() {
        warn!("shutdown builtin zygisk failed: {e}");
    }
    // A soft reboot is one of the two points at which a disabled built-in stops: the
    // monitor is gone above, so its files can go too. An enabled one is restaged by
    // the post-fs-data replay below, which is why this is a no-op then.
    if let Err(e) = crate::builtin_zygisk::cleanup_disabled() {
        warn!("cleanup builtin zygisk failed: {e}");
    }
    run_stage(
        "emulated-soft-reboot",
        ScriptWait::Until(Instant::now() + defs::EMULATED_SOFT_REBOOT_TIMEOUT),
    );

    // Flush writes made by the emulated-soft-reboot stage and builtin zygisk
    // cleanup before stopping Android services.
    info!("sync filesystems before stop");
    rustix::fs::sync();

    let mut waitsys = match Waitsys::spawn() {
        Ok(waitsys) => Some(waitsys),
        Err(error) => {
            warn!("failed to start waitsys: {error:#}");
            None
        }
    };
    let wait_after_stop = waitsys.as_ref().is_some_and(|waitsys| {
        if let Err(error) = waitsys.wait_for_signal(1, defs::WAITSYS_READY_TIMEOUT) {
            warn!("waitsys failed to collect services: {error:#}");
            false
        } else {
            true
        }
    });
    if !wait_after_stop {
        terminate_waitsys(&mut waitsys);
    }

    info!("stop");
    let status = Command::new("stop").status().context("stop failed")?;
    if !status.success() {
        warn!("stop exited with status: {status}");
    }

    if let Some(waitsys) = waitsys.as_ref()
        && let Err(error) = waitsys.wait_for_signal(2, defs::WAITSYS_STOP_TIMEOUT)
    {
        warn!("waitsys failed while waiting for services to stop: {error:#}");
    }
    terminate_waitsys(&mut waitsys);

    info!("post-fs-data");
    on_post_fs_data()?;
    if !no_pid_reset {
        reset_pid_counter_before_start();
    } else {
        info!("PID counter reset disabled by option");
    }
    info!("start");
    let status = Command::new("start").status().context("start failed")?;
    if !status.success() {
        warn!("start exited with status: {status}");
    }
    info!("services");
    on_services();
    if let Err(e) = wait_for_boot_completed() {
        warn!("wait for boot completed failed: {e}");
    }
    restart_keystore2();
    on_boot_completed();

    unsafe {
        _exit(0);
    }
}
