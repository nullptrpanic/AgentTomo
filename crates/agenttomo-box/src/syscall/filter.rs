use nix::{errno::Errno, libc};
use std::io;

/// A straight equality filter, not a general BPF compiler. Unselected syscalls
/// retain the outer sandbox's behavior; this cannot relax an existing filter.
pub fn install(numbers: &[i64]) -> io::Result<()> {
    prepare(numbers)()
}

/// Allocate the filter before fork. The returned pre-exec hook only issues prctl.
pub fn prepare(numbers: &[i64]) -> impl Fn() -> io::Result<()> + Send + Sync + 'static {
    let filter = program(numbers);
    move || {
        if !super::SUPPORTED {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "seccomp syscall auditing is only supported on x86_64 Linux",
            ));
        }
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr().cast_mut(),
        };
        nix::sys::prctl::set_no_new_privs()?;
        let result =
            unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) };
        Errno::result(result)?;
        Ok(())
    }
}

fn program(numbers: &[i64]) -> Vec<libc::sock_filter> {
    let statement = |code: u32, k| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |op, k, jt, jf| libc::sock_filter {
        code: (libc::BPF_JMP | op | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let ret = |value| statement(libc::BPF_RET | libc::BPF_K, value);
    // Linux UAPI asm/unistd.h. The x32 ABI shares the x86_64 audit architecture.
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    let mut filter = vec![
        statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 4),
        jump(libc::BPF_JEQ, super::NATIVE_ARCH, 1, 0),
        ret(libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32)),
        statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0),
        jump(libc::BPF_JSET, X32_SYSCALL_BIT, 0, 1),
        ret(libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32)),
    ];
    for number in numbers {
        filter.push(jump(libc::BPF_JEQ, *number as u32, 0, 1));
        filter.push(ret(libc::SECCOMP_RET_TRACE));
    }
    filter.push(ret(libc::SECCOMP_RET_ALLOW));
    filter
}

#[cfg(test)]
mod tests {
    use super::*;

    // Evaluate the small instruction subset emitted above without changing the
    // test process's security policy or relying on host compatibility support.
    fn decision(arch: u32, number: u32) -> u32 {
        let filter = program(&[7]);
        let mut acc = 0;
        let mut pc = 0;
        while let Some(ins) = filter.get(pc) {
            pc += 1;
            match ins.code as u32 {
                code if code == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => {
                    acc = match ins.k {
                        0 => number,
                        4 => arch,
                        _ => panic!("unexpected offset"),
                    };
                }
                code if code == libc::BPF_RET | libc::BPF_K => return ins.k,
                code => {
                    let take = match code {
                        c if c == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K => acc == ins.k,
                        c if c == libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K => acc & ins.k != 0,
                        _ => panic!("unexpected instruction"),
                    };
                    pc += usize::from(if take { ins.jt } else { ins.jf });
                }
            }
        }
        panic!("unterminated filter")
    }

    #[test]
    fn only_native_abi_reaches_the_watched_number_filter() {
        let native = super::super::NATIVE_ARCH;
        let reject = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
        assert_eq!(decision(native, 7), libc::SECCOMP_RET_TRACE);
        assert_eq!(decision(native, 8), libc::SECCOMP_RET_ALLOW);
        assert_eq!(decision(0, 7), reject);
        assert_eq!(decision(native, 0x4000_0007), reject);
        assert_eq!(decision(native, 0x4000_0008), reject);
    }
}
