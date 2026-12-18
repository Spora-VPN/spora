//! Named network namespaces: shell commands inside them, and "host" threads
//! pinned into them running tokio runtimes (current-thread by default; see
//! [`HostRuntime`]).
//!
//! Socket-binding rule: a socket lives in the netns of the thread that
//! creates it. spora-core binds sockets only from tokio tasks (verified —
//! no spawn_blocking/std::thread escape hatches), so running a peer on a
//! current-thread runtime whose thread has `setns`'d into a namespace pins
//! every socket that peer will ever create — including direct-upgrade punch
//! sockets and reconnect re-dials — into that namespace. Threads (and tokio's
//! lazily-spawned blocking pool) inherit the spawning thread's netns.

use std::ffi::CString;
use std::future::Future;
use std::os::unix::process::CommandExt as _;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

pub struct Netns {
    name: String,
}

/// The runtime a host runs its tasks on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostRuntime {
    /// A current-thread runtime on the pinned host thread: every task of the
    /// host runs on that one thread (the lab's default).
    #[default]
    CurrentThread,
    /// A multi-thread runtime with this many workers, which the pinned host
    /// thread `block_on`s the host's future on: the shape of an app's
    /// runtime (the FFI's), where the call that starts a share returns and
    /// its tasks run on the workers. The workers and the blocking pool are
    /// spawned from the host thread or from each other, so they inherit its
    /// namespace like everything else.
    MultiThread { workers: usize },
}

impl HostRuntime {
    /// `current` or `multi:<workers>`.
    pub fn parse(v: &str) -> Result<HostRuntime, String> {
        match v {
            "current" => Ok(HostRuntime::CurrentThread),
            _ => match v.strip_prefix("multi:").map(str::parse::<usize>) {
                Some(Ok(workers)) if workers > 0 => Ok(HostRuntime::MultiThread { workers }),
                _ => Err(format!("{v:?}: want current or multi:<workers>")),
            },
        }
    }

    /// The runtime the environment variable `var` names, `None` when it is
    /// unset or empty.
    pub fn from_env(var: &str) -> Result<Option<HostRuntime>, String> {
        match std::env::var(var) {
            Ok(v) if !v.is_empty() => HostRuntime::parse(&v)
                .map(Some)
                .map_err(|e| format!("{var}={e}")),
            _ => Ok(None),
        }
    }
}

impl Netns {
    /// `ip netns add <name>` — requires the harness namespaces to be set up.
    pub fn add(name: &str) -> Result<Netns, String> {
        run_checked(Command::new("ip").args(["netns", "add", name]))?;
        let ns = Netns {
            name: name.to_string(),
        };
        // Every namespace gets loopback up; lots of tools assume it.
        ns.run("ip link set lo up")?;
        Ok(ns)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn path(&self) -> String {
        format!("/run/netns/{}", self.name)
    }

    /// A `Command` that will execute inside this namespace (setns in the
    /// child between fork and exec — no `ip netns exec` indirection).
    pub fn command(&self, program: &str) -> Command {
        command_at(&self.path(), program)
    }

    /// Run a whitespace-splittable command line inside the namespace,
    /// returning stdout. Errors carry the command and stderr.
    pub fn run(&self, line: &str) -> Result<String, String> {
        let mut parts = line.split_whitespace();
        let prog = parts.next().ok_or("empty command")?;
        let mut cmd = self.command(prog);
        cmd.args(parts);
        run_checked(&mut cmd).map_err(|e| format!("[ns {}] {line}: {e}", self.name))
    }

    /// Move the *current thread* into this namespace. Only for dedicated
    /// host threads — never call on a thread that will outlive its purpose.
    pub fn enter(&self) -> Result<(), String> {
        enter_by_path(&self.path())
    }

    /// Spawn a "host": an OS thread pinned into this namespace running a
    /// current-thread tokio runtime. `make` receives a token cancelled by
    /// [`HostHandle::stop`]/drop; the runtime exits when either the token
    /// fires or the produced future completes.
    pub fn spawn_host<F, Fut>(&self, label: &str, make: F) -> Result<HostHandle, String>
    where
        F: FnOnce(CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = ()>,
    {
        self.spawn_host_on(label, HostRuntime::CurrentThread, make)
    }

    /// [`spawn_host`](Netns::spawn_host) on the given runtime.
    pub fn spawn_host_on<F, Fut>(
        &self,
        label: &str,
        runtime: HostRuntime,
        make: F,
    ) -> Result<HostHandle, String>
    where
        F: FnOnce(CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = ()>,
    {
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        // The thread must NOT hold an owning `Netns`: if entry (or the spawn
        // itself) fails, dropping one would `ip netns del` a namespace the
        // topology still owns. Capture only the path.
        let ns_path = self.path();
        let label = format!("{}@{}", label, self.name);
        let threads = Arc::new(HostThreads::default());
        let threads_in = threads.clone();
        let thread = std::thread::Builder::new()
            .name(label.clone())
            .spawn(move || {
                // First thing: publish the tid so HostHandle::cpu_time can
                // account this thread (on a current-thread runtime everything
                // the host does — peer tasks, netstack, blocking handle calls
                // — runs right here).
                threads_in.started();
                if let Err(e) = enter_by_path(&ns_path) {
                    log::error!("host {label}: {e}");
                    return;
                }
                let mut builder = match runtime {
                    HostRuntime::CurrentThread => tokio::runtime::Builder::new_current_thread(),
                    HostRuntime::MultiThread { workers } => {
                        let mut b = tokio::runtime::Builder::new_multi_thread();
                        // The host's label (up to its '@') names its
                        // runtime's threads, for ps, top and strace.
                        let name = label.split('@').next().unwrap_or("host");
                        b.worker_threads(workers.max(1))
                            .thread_name(format!("{name}-rt"));
                        b
                    }
                };
                // Every thread the runtime starts (workers, the blocking
                // pool) counts toward the host's CPU too.
                let on_start = threads_in.clone();
                let on_stop = threads_in.clone();
                let rt = builder
                    .enable_all()
                    .on_thread_start(move || on_start.started())
                    .on_thread_stop(move || on_stop.stopped())
                    .build()
                    .expect("build host runtime");
                rt.block_on(async move {
                    let fut = make(token.clone());
                    tokio::select! {
                        _ = token.cancelled() => {}
                        _ = fut => {}
                    }
                });
                // A multi-thread runtime's drop waits for its workers; a task
                // stuck in a blocking call must not hang the suite.
                rt.shutdown_timeout(Duration::from_secs(2));
            })
            .map_err(|e| format!("spawn host thread: {e}"))?;
        Ok(HostHandle {
            cancel,
            thread: Some(thread),
            threads,
        })
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "del", &self.name])
            .status();
    }
}

/// The threads of one host: the pinned host thread and every thread its
/// runtime started, by kernel tid, and what the ones that have exited used.
#[derive(Default)]
struct HostThreads {
    inner: Mutex<HostThreadsInner>,
}

#[derive(Default)]
struct HostThreadsInner {
    live: Vec<libc::pid_t>,
    exited: Duration,
    exited_waits: u64,
}

impl HostThreads {
    /// Called on the thread itself, first thing.
    fn started(&self) {
        let tid = unsafe { libc::gettid() };
        self.inner.lock().unwrap().live.push(tid);
    }

    /// Called on the thread itself, last thing: what it used is kept.
    fn stopped(&self) {
        let tid = unsafe { libc::gettid() };
        let used = own_thread_cpu_time();
        let waits = thread_waits(tid).unwrap_or(0);
        let mut inner = self.inner.lock().unwrap();
        inner.live.retain(|t| *t != tid);
        inner.exited += used;
        inner.exited_waits += waits;
    }

    fn waits(&self) -> Option<u64> {
        let inner = self.inner.lock().unwrap();
        if inner.live.is_empty() {
            return None;
        }
        let mut total = inner.exited_waits;
        for tid in &inner.live {
            total += thread_waits(*tid)?;
        }
        Some(total)
    }

    fn cpu_time(&self) -> Option<Duration> {
        let inner = self.inner.lock().unwrap();
        if inner.live.is_empty() {
            return None;
        }
        let mut total = inner.exited;
        for tid in &inner.live {
            total += thread_cpu_time(*tid)?;
        }
        Some(total)
    }
}

/// Owns a host thread; cancels and joins it on `stop()`/drop.
pub struct HostHandle {
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<()>>,
    /// The host thread's and its runtime's threads, each published by the
    /// thread itself as it starts — lets [`cpu_time`](HostHandle::cpu_time)
    /// read their /proc entries.
    threads: Arc<HostThreads>,
}

impl HostHandle {
    pub fn stop(mut self) {
        self.shutdown();
    }

    /// CPU time consumed by the host so far: its pinned thread and every
    /// thread its runtime started (workers, the blocking pool), from
    /// `/proc/self/task/<tid>/schedstat` (or `stat`'s utime + stime where
    /// there is none). This is exactly the simulated host's compute, on
    /// either [`HostRuntime`]; threads the host's code starts on its own
    /// (`std::thread`) are not in it. `None` until the thread has published
    /// its tid, once the host has exited, or on any read or parse failure.
    pub fn cpu_time(&self) -> Option<Duration> {
        self.threads.cpu_time()
    }

    /// How many times the host's threads (those [`cpu_time`] counts) have
    /// gone to sleep so far: their voluntary context switches, each a wait
    /// that something had to wake (a socket, a timer, another thread).
    ///
    /// [`cpu_time`]: HostHandle::cpu_time
    pub fn waits(&self) -> Option<u64> {
        self.threads.waits()
    }

    fn shutdown(&mut self) {
        self.cancel.cancel();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for HostHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// [`Netns::command`] for the namespace mounted at `ns_path`, for holders that
/// must not own a `Netns` (dropping one deletes the namespace).
pub(crate) fn command_at(ns_path: &str, program: &str) -> Command {
    let mut cmd = Command::new(program);
    // Pre-build the CString: allocating after fork in a threaded process
    // can deadlock on the allocator lock.
    let path = CString::new(ns_path).unwrap();
    unsafe {
        cmd.pre_exec(move || {
            let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setns(fd, libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(fd);
            Ok(())
        });
    }
    cmd
}

/// setns(CLONE_NEWNET) the current thread into the namespace at `path`.
fn enter_by_path(path: &str) -> Result<(), String> {
    let cpath = CString::new(path).unwrap();
    let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "open {}: {}",
            path,
            std::io::Error::last_os_error()
        ));
    }
    let r = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
    unsafe { libc::close(fd) };
    if r != 0 {
        return Err(format!(
            "setns {}: {}",
            path,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub(crate) fn run_checked(cmd: &mut Command) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("spawn: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "exit {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// CPU time of thread `tid` of this process: the scheduler's nanosecond
/// count (`schedstat`, first field), else `stat`'s utime + stime ticks.
fn thread_cpu_time(tid: libc::pid_t) -> Option<Duration> {
    if let Ok(s) = std::fs::read_to_string(format!("/proc/self/task/{tid}/schedstat"))
        && let Some(ns) = s
            .split_whitespace()
            .next()
            .and_then(|f| f.parse::<u64>().ok())
    {
        return Some(Duration::from_nanos(ns));
    }
    let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).ok()?;
    let ticks = stat_cpu_ticks(&stat)?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 {
        return None;
    }
    Some(Duration::from_secs_f64(ticks as f64 / hz as f64))
}

/// `voluntary_ctxt_switches` of thread `tid` of this process.
fn thread_waits(tid: libc::pid_t) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The calling thread's CPU time (`CLOCK_THREAD_CPUTIME_ID`); zero if the
/// clock cannot be read.
fn own_thread_cpu_time() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } != 0 {
        return Duration::ZERO;
    }
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// utime + stime (clock ticks; fields 14 + 15) from a `/proc/.../stat` line.
///
/// Field 2 (`comm`) is parenthesized and may itself contain spaces and
/// parentheses (it is the free-form thread name), so fields are counted
/// from after the LAST `)`: the remainder starts at field 3 (state),
/// putting utime at whitespace-index 11 and stime at 12.
fn stat_cpu_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime + stime)
}

#[cfg(test)]
mod tests {
    use super::stat_cpu_ticks;

    #[test]
    fn stat_parser_survives_nasty_comm() {
        // comm = "(a b) c": contains spaces, a nested '(' and an early ')'.
        // Fields after the last ')': state ppid pgrp session tty_nr tpgid
        // flags minflt cminflt majflt cmajflt utime stime ...
        let line = "1234 ((a b) c) R 1 2 3 4 5 6 7 8 9 10 42 58 0 0 20 0 1 0 100 0 0";
        assert_eq!(stat_cpu_ticks(line), Some(42 + 58));
    }

    #[test]
    fn stat_parser_plain_comm() {
        let line = "77 (tokio-runtime-w) S 1 77 77 0 -1 4194368 0 0 0 0 3 4 0 0 20 0 1 0 5 0 0";
        assert_eq!(stat_cpu_ticks(line), Some(7));
    }

    #[test]
    fn stat_parser_rejects_malformed_lines() {
        assert_eq!(stat_cpu_ticks(""), None);
        assert_eq!(stat_cpu_ticks("1234 no-parens R 1 2"), None);
        // Truncated before utime/stime.
        assert_eq!(stat_cpu_ticks("1234 (x) R 1 2 3 4 5 6 7 8 9 10"), None);
        // Non-numeric utime.
        assert_eq!(
            stat_cpu_ticks("1234 (x) R 1 2 3 4 5 6 7 8 9 10 nope 58"),
            None
        );
    }
}
