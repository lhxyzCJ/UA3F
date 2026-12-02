//! Thin command runner used by the firewall backends.
//!
//! The Go implementation talks to iptables/nftables through netlink libraries.
//! The Rust port shells out to the `iptables`, `ipset` and `nft` binaries instead
//! (see DECISIONS A20); a [`Runner`] abstraction keeps the command generation
//! testable without touching a live firewall.

use std::io;
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// Result of running an external command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunOutput {
    /// Exit code when the process was started.
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl RunOutput {
    /// Whether the command reported success.
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// Runs external commands.
pub trait Runner: Send + Sync {
    /// Run `program` with `args`.
    fn run(&self, program: &str, args: &[String]) -> io::Result<RunOutput>;

    /// Run `program` with `args`, feeding `stdin` to it.
    fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        _stdin: &str,
    ) -> io::Result<RunOutput> {
        self.run(program, args)
    }
}

/// Runs the real binaries on the host.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<RunOutput> {
        let output = Command::new(program).args(args).output()?;
        Ok(RunOutput {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &str,
    ) -> io::Result<RunOutput> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        {
            use std::io::Write;
            if let Some(mut pipe) = child.stdin.take() {
                pipe.write_all(stdin.as_bytes())?;
            }
        }
        let output = child.wait_with_output()?;
        Ok(RunOutput {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// One recorded invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

impl Invocation {
    /// `program arg1 arg2` rendering, handy in assertions.
    pub fn command_line(&self) -> String {
        if self.args.is_empty() {
            self.program.clone()
        } else {
            format!("{} {}", self.program, self.args.join(" "))
        }
    }
}

/// Records invocations and answers with a configurable result.
#[derive(Debug, Default)]
pub struct MockRunner {
    invocations: Mutex<Vec<Invocation>>,
    stdout: Mutex<String>,
    stderr: Mutex<String>,
    status: Mutex<Option<i32>>,
}

impl MockRunner {
    pub fn new() -> Self {
        Self {
            invocations: Mutex::new(Vec::new()),
            stdout: Mutex::new(String::new()),
            stderr: Mutex::new(String::new()),
            status: Mutex::new(Some(0)),
        }
    }

    /// Make every command answer with `stdout`.
    pub fn with_stdout(self, stdout: &str) -> Self {
        *self.stdout.lock().expect("stdout") = stdout.to_string();
        self
    }

    /// Make every command fail with `status` and `stderr`.
    pub fn with_failure(self, status: i32, stderr: &str) -> Self {
        *self.status.lock().expect("status") = Some(status);
        *self.stderr.lock().expect("stderr") = stderr.to_string();
        self
    }

    /// Recorded invocations, in order.
    pub fn invocations(&self) -> Vec<Invocation> {
        self.invocations.lock().expect("invocations").clone()
    }

    /// All command lines, in order.
    pub fn command_lines(&self) -> Vec<String> {
        self.invocations()
            .iter()
            .map(Invocation::command_line)
            .collect()
    }

    /// Clear recorded invocations.
    pub fn clear(&self) {
        self.invocations.lock().expect("invocations").clear();
    }

    fn record(&self, program: &str, args: &[String], stdin: Option<String>) {
        self.invocations
            .lock()
            .expect("invocations")
            .push(Invocation {
                program: program.to_string(),
                args: args.to_vec(),
                stdin,
            });
    }
}

impl Runner for MockRunner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<RunOutput> {
        self.record(program, args, None);
        Ok(RunOutput {
            status: *self.status.lock().expect("status"),
            stdout: self.stdout.lock().expect("stdout").clone(),
            stderr: self.stderr.lock().expect("stderr").clone(),
        })
    }

    fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &str,
    ) -> io::Result<RunOutput> {
        self.record(program, args, Some(stdin.to_string()));
        Ok(RunOutput {
            status: *self.status.lock().expect("status"),
            stdout: self.stdout.lock().expect("stdout").clone(),
            stderr: self.stderr.lock().expect("stderr").clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_runner_records_commands() {
        let runner = MockRunner::new();
        runner.run("nft", &["list".into()]).expect("run");
        runner
            .run_with_stdin("nft", &["-f".into(), "-".into()], "add table inet UA3F")
            .expect("run");
        let lines = runner.command_lines();
        assert_eq!(lines[0], "nft list");
        assert_eq!(lines[1], "nft -f -");
        let invocations = runner.invocations();
        assert_eq!(invocations[1].stdin.as_deref(), Some("add table inet UA3F"));
    }

    #[test]
    fn mock_runner_can_fail() {
        let runner = MockRunner::new().with_failure(1, "permission denied");
        let output = runner.run("iptables", &[]).expect("run");
        assert!(!output.success());
        assert_eq!(output.stderr, "permission denied");
    }
}
