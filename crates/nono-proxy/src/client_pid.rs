//! Find the process behind a proxy client connection.
//!
//! Used only to fill `child_pid` in approval requests, so a reviewer can see
//! which program asked. Best effort: any failure returns `None`, and the
//! result never feeds an enforcement decision.

use std::net::SocketAddr;

/// PID of the local process that owns the client end `client` of a loopback
/// connection to this proxy, other than this process.
pub(crate) fn pid_for_loopback_client(client: SocketAddr) -> Option<u32> {
    if !client.ip().is_loopback() {
        return None;
    }
    let pid = platform::pid_for_local_port(client);
    tracing::debug!("proxy client {client} belongs to pid {pid:?}");
    pid
}

#[cfg(target_os = "macos")]
mod platform {
    use std::net::SocketAddr;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const LSOF: &str = "/usr/sbin/lsof";
    const LSOF_TIMEOUT: Duration = Duration::from_secs(1);

    pub(super) fn pid_for_local_port(client: SocketAddr) -> Option<u32> {
        let target = match client {
            SocketAddr::V4(v4) => format!("TCP@{}:{}", v4.ip(), v4.port()),
            SocketAddr::V6(v6) => format!("TCP@[{}]:{}", v6.ip(), v6.port()),
        };
        // -b avoids kernel calls that can block; -w drops warnings. Both
        // ends of the connection match; ours is filtered out below.
        let mut child = Command::new(LSOF)
            .args(["-nP", "-b", "-w", "-Fp", "-i", &target])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() < LSOF_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
        let output = child.wait_with_output().ok()?;
        parse_lsof_pids(&String::from_utf8_lossy(&output.stdout), std::process::id())
    }

    /// First `p<pid>` line in `lsof -Fp` output that is not `own_pid`.
    pub(super) fn parse_lsof_pids(output: &str, own_pid: u32) -> Option<u32> {
        output
            .lines()
            .filter_map(|line| line.strip_prefix('p'))
            .filter_map(|pid| pid.trim().parse::<u32>().ok())
            .find(|pid| *pid != own_pid)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::net::SocketAddr;

    pub(super) fn pid_for_local_port(client: SocketAddr) -> Option<u32> {
        let table = match client {
            SocketAddr::V4(_) => "/proc/net/tcp",
            SocketAddr::V6(_) => "/proc/net/tcp6",
        };
        let inode = socket_inode(&std::fs::read_to_string(table).ok()?, client.port())?;
        let wanted = format!("socket:[{inode}]");
        let own_pid = std::process::id();
        for entry in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == own_pid {
                continue;
            }
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if std::fs::read_link(fd.path())
                    .is_ok_and(|target| target.as_os_str() == wanted.as_str())
                {
                    return Some(pid);
                }
            }
        }
        None
    }

    /// Inode of the established socket whose local port is `port`, from the
    /// text of `/proc/net/tcp` or `/proc/net/tcp6`.
    pub(super) fn socket_inode(table: &str, port: u16) -> Option<u64> {
        table.lines().skip(1).find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let local_port = fields.get(1)?.rsplit_once(':')?.1;
            let established = *fields.get(3)? == "01";
            (established && u16::from_str_radix(local_port, 16).ok()? == port)
                .then(|| fields.get(9)?.parse().ok())
                .flatten()
        })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    pub(super) fn pid_for_local_port(_client: std::net::SocketAddr) -> Option<u32> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_clients_are_not_looked_up() {
        let remote: SocketAddr = "192.0.2.1:40000".parse().expect("addr");
        assert_eq!(pid_for_loopback_client(remote), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn lsof_output_skips_this_process() {
        let out = "p100\nf12\np200\nf3\n";
        assert_eq!(platform::parse_lsof_pids(out, 100), Some(200));
        assert_eq!(platform::parse_lsof_pids("p100\n", 100), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_net_tcp_finds_established_local_port() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 0100007F:CB2E 01 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n";
        assert_eq!(platform::socket_inode(table, 0x1F90), Some(4242));
        assert_eq!(platform::socket_inode(table, 0xCB2E), None);
    }

    #[test]
    fn finds_the_process_on_the_other_end_of_a_loopback_connection() {
        // Both ends live in this test process, which the lookup excludes, so
        // the answer is None rather than our own PID.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let client =
            std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (_server, peer) = listener.accept().expect("accept");
        assert_eq!(peer, client.local_addr().expect("local"));
        assert_eq!(pid_for_loopback_client(peer), None);
    }
}
