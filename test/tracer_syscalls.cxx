// C++
#include <iostream>
#include <regex>
#include <utility>
#include <vector>

// Linux
#include <sys/prctl.h> // for PR_THP_DISABLE_EXCEPT_ADVISED
#include <sys/syscall.h> // for SYS_ #ifdefs

// clues
#include <clues/arch.hxx>

// Test
#include "utils/TestBase.hxx"
#include "utils/TracerInvoker.hxx"

/*
 * This tests the command line tracer `clues` on an application level by
 * inspecting the output when tracing well-known sample binaries and matching
 * against regular expressions.
 */

namespace {

struct StringVector :
		public std::vector<std::string> {
	constexpr StringVector(const char *s) :
		std::vector<std::string>{{std::string{s}}} {
	}

	constexpr StringVector(std::initializer_list<const char*> l) {
		for (const auto s: l) {
			push_back(std::string{s});
		}
	}
};

#ifdef COSMOS_I386
#	define NEW_MMAP "mmap2()"
#else
#	define NEW_MMAP "mmap()"
#endif

/*
 * these search/replace patterns allow to use symbolic names in regular
 * expressions in TestSpec.exprs below. This way regular expressions are
 * easier to write and read and we can also adapt more easily to changes in
 * tracer output.
 */
const std::vector<std::pair<std::string, std::string>> REGEX_SEARCH_REPLACE = {
	{"{addr}", R"((0x[0-9a-f]+)|NULL)"},
	{"{hex}", R"(0x[0-9a-f]+)"},
	{"{fd}", R"([0-9]+)"},
	{"{bitmask}", R"(0x[0-9a-f]+)"},
	{"{decimal}", R"([0-9]+)"},
	{"{pid}", R"([0-9]+)"},
	{"{uid}", R"([0-9]+)"},
	{"{gid}", R"([0-9]+)"},
	// match a string surrounded by double-quotes, also supporting
	// embedded escaped \" characters.
	// Optionally a suffix ending in (...) if the string was truncated.
	{"{string}", R"("(?:\\.|[^"\\])*(\.\.\.)?")"},
	{"{bitlabels}", R"(\([^)]*\))"},
	{"{bool}", R"((false|true))"},
	{"{buffer}", R"("[^"]+"(\.\.\.)?)"},
};

struct TestSpec {
	/// Basename and command line of the sample binary to run. If empty then the name found in `filter` will be used as basename.
	StringVector sample_cmdline;
	/// Filter to pass to `clues` `-e` argument like `openat,openat2`
	std::string filter;
	/// Regular expressions to match against trace output.
	std::vector<std::string> exprs;
	/// A name for the test case.
	std::string_view label;

	constexpr TestSpec(const StringVector cmdline, const std::string _filter, const std::vector<std::string> _exprs, const std::string_view _label = {}) :
		sample_cmdline{cmdline},
		filter{_filter},
		exprs{_exprs},
		label{_label} {
	}
};

const std::vector<TestSpec> TEST_SPECS{
#ifdef CLUES_HAVE_ACCESS
	TestSpec{"access", "access,faccessat,faccessat2", {
			R"(access\(path="/etc/fstab", check=R_OK\) = 0)",
			R"(faccessat\(fd={fd}, path="fstab", check=W_OK\) = 13)",
			R"(faccessat2\(fd={fd}, path="fstab", check=X_OK, flags={bitmask} \(AT_EACCESS\)\) = 13)"
		}, "*access*()"
	},
#endif
#ifdef CLUES_HAVE_ALARM
	TestSpec{{}, "alarm", {
		R"(alarm\(seconds={decimal}\) = 0)"
	}},
#endif
#ifdef CLUES_HAVE_ARCH_PRCTL
	TestSpec{"prctl", "arch_prctl", {
			R"(arch_prctl\(op=ARCH_SET_CPUID, enable=[01]\) = [0-9]+)",
			R"(arch_prctl\(op=ARCH_GET_CPUID\) = [0-9]+)",
#	ifdef COSMOS_X86_64
			R"(arch_prctl\(op=ARCH_GET_FS, \*base={addr} → \[{addr}\]\) = 0)",
			R"(arch_prctl\(op=ARCH_GET_GS, \*base={addr} → \[{addr}\]\) = 0)",
			R"(arch_prctl\(op=ARCH_SET_FS, base={addr}\) = 0)",
			R"(arch_prctl\(op=ARCH_SET_GS, base={addr}\) = 0)"
#	endif
	}},
#endif
	TestSpec{{}, "break", {
			R"(break\(req_addr=0x4711\) = {addr})"
	}, "brk()"},
	TestSpec{{"nanosleep", "0", "500"}, "clock_nanosleep,clock_nanosleep_time64", {
			R"(clock_nanosleep\(clockid=CLOCK_MONOTONIC, flags=TIMER_ABSTIME, time=\{{decimal}s, {decimal}ns\}, rem={addr}\) = 0)"
#ifdef CLUES_I386
			R"(clock_nanosleep_time64\(clockid=CLOCK_MONOTONIC, flags=TIMER_ABSTIME, time=\{{decimal}s, {decimal}ns\}, rem=0xffe10a50\) = 0 \(success\))"
#endif
	}},
	TestSpec{{"nanosleep", "0", "500"}, "nanosleep", {
			R"(nanosleep\(req_time=\{{decimal}s, {decimal}ns\}, rem_time={addr}\) = 0)"
	}},
	TestSpec{"clone", "clone,clone3", {
			R"(clone\(flags={bitmask} \(CLONE_.*SIGCHLD\), stack={addr}, parent_tid={addr} → \[{decimal}\]\) = {pid})",
			R"(clone3\(cl_args=\{flags=0x[0-9a-f]+ \(CLONE_CHILD_SETTID.*CLONE_PIDFD\), pidfd=0x[0-9a-f]+ → \[[0-9\], child_tid=0x[0-9a-f]+, parent_tid=0x[0-9a-f]+ → [[0-9]+], exit_signal=SIGCHLD, stack=NULL, stack_size=0, set_tid=NULL, set_tid_size=0}, size=88\) = [0-9]+)"
	}, "clone*()"},
	TestSpec{{}, "close", {
			R"(close\(fd=[0-9]\))"
	}},
	TestSpec{{}, "execve", {
			R"(execve\(filename="[^"]+", argv=\[[^\]]+\], envp=\[.*\]\) = 0)",
	}},
	TestSpec{{"execve", "execveat"}, "execveat", {
			R"(execveat\(fd=[0-9], filename="", argv=\[[^\]]+\], envp=\[.*\], flags=0x[0-9a-f]+ \(AT_EMPTY_PATH\)\) = 0)",
	}},
	TestSpec{"exit", "exit_group", {
			R"(exit_group\(status=[0-9]+\) = )"
	}},
	TestSpec{{}, "getrandom", {
			R"(getrandom\(buf="[^"]+", size=16, flags=0x0 \(\)\) = 16)",
	}},
	TestSpec{"fcntl", "fcntl,fcntl64", {
			/* output differs quite chaotically here between x86-64 and i386, thus we need to add some degree of freedom in some spots */
			R"(fcntl(64)?\(fd=[0-9]+, op=F_DUPFD, lowest_fd=[0-9]+\) = [0-9]+)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_DUPFD_CLOEXEC, lowest_fd=[0-9]+\) = [0-9]+)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETFD\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETFD, fdflags=0x1 \(FD_CLOEXEC\)\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETFD\) = 0x1)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETFL, flags=0x400 \(O_RDONLY\|O_APPEND\)\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETFL\) = 0x401 \(O_WRONLY\|O_APPEND\))",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLK(64)?, flock=\{l_type=F_RDLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLK(64)?, flock=\{l_type=F_UNLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLKW(64)?, flock=\{l_type=F_RDLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETLK(64)?, flock=\{l_type=F_UNLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLK(64)?, flock=\{l_type=F_WRLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLK(64)?, flock=\{l_type=F_UNLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_OFD_SETLK(64)?, flock=\{l_type=F_RDLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_OFD_SETLKW(64)?, flock=\{l_type=F_RDLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_OFD_GETLK(64)?, flock=\{l_type=F_RDLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_OFD_SETLK(64)?, flock=\{l_type=F_WRLCK, l_whence=SEEK_CUR, l_start=10, l_len=100, l_pid=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETOWN, pid=[0-9]+\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETOWN\) = [0-9]+)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETOWN_EX, owner_ex=\{type=F_OWNER_PGRP, id=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETOWN_EX, owner_ex=\{type=F_OWNER_PID, id=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETOWN_EX, owner_ex=\{type=F_OWNER_PID, id=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETOWN_EX, owner_ex=\{type=F_OWNER_TID, id=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETOWN_EX, owner_ex=\{type=F_OWNER_TID, id=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETOWN_EX, owner_ex=\{type=F_OWNER_PGRP, id=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETOWN_EX, owner_ex=\{type=F_OWNER_PGRP, id=[0-9]+\}\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETSIG, signum=.*\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETSIG\) = )",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETSIG, signum=SIGUSR1\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETSIG\) = SIGUSR1)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETLEASE\) = F_UNLCK)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLEASE, lease=F_WRLCK\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLEASE, lease=F_RDLCK\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETLEASE\) = F_RDLCK)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETLEASE, lease=F_UNLCK\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_NOTIFY, events=0x80000009 \(DN_ACCESS\|DN_DELETE\|DN_MULTISHOT\)\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_NOTIFY, events=0x0 \(\)\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_SETPIPE_SZ, pipe size=5192\) = [0-9]+)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GETPIPE_SZ\) = [0-9]+)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_ADD_SEALS, flags=0x2 \(F_SEAL_SHRINK\)\) = 0)",
			R"(fcntl(64)?\(fd=[0-9]+, op=F_GET_SEALS\) = 0x2)",
	}},
	TestSpec{"futex", "futex,futex_time64", {
		R"(futex\(addr={addr}, op=0x1 \(FUTEX_WAKE\), nwakeup=[0-9]+\) = 0)",
		R"(futex\(addr={addr}, op=0x100 \(FUTEX_WAIT\|FUTEX_CLOCK_REALTIME\), value=[0-9]+, timeout=\{[0-9]+s, [0-9]+ns\}\) = [0-9]+)",
#ifdef COSMOS_I386
		R"(futex_time64\(addr={addr}, op=0x80 \(FUTEX_WAIT|FUTEX_PRIVATE_FLAG\), value=1, timeout=\{1s, 100ns\}\) = 11 \(EAGAIN\) \(errno\))",
#endif
		/* TODO: cover more futex variants */
	}},
#ifdef CLUES_HAVE_LEGACY_GETDENTS
	TestSpec{{}, "getdents", {
		R"(getdents\(fd=[0-9]+, dirent=[0-9]+ entries: \{d_ino=[0-9]+, d_off=[0-9]+, d_reclen=[0-9]+, d_name="[^"]+", d_type=DT_[A-Z]+\}, .*\}, size=[0-9]+\) = [0-9]+)"
	}},
#endif
	TestSpec{"getdents", "getdents64", {
		R"(getdents64\(fd=[0-9]+, dirent=[0-9]+ entries: \{d_ino=[0-9]+, d_off=[0-9]+, d_reclen=[0-9]+, d_name="[^"]+", d_type=DT_[A-Z]+\}, .*\}, size=[0-9]+\) = [0-9]+)"
	}},
	TestSpec{"getids", "getuid", {
		R"(getuid\(\) = [0-9]+)"
	}},
	TestSpec{"getids", "geteuid", {
		R"(geteuid\(\) = [0-9]+)"
	}},
	TestSpec{"getids", "getgid", {
		R"(getgid\(\) = [0-9]+)"
	}},
	TestSpec{"getids", "getegid", {
		R"(getegid\(\) = [0-9]+)"
	}},
	TestSpec{"getids", "getpid", {
		R"(getpid\(\) = [0-9]+ \(pid\))"
	}},
	TestSpec{"getids", "getppid", {
		R"(getppid\(\) = [0-9]+ \(pid\))"
	}},
	TestSpec{"getids", "getpgid", {
		R"(getpgid\(pid=[0-9]+\) = [0-9]+ \(pgid\))"
	}},
	TestSpec{"getids", "gettid", {
		R"(gettid\(\) = [0-9]+ \(tid\))"
	}},
	TestSpec{"getids", "getsid", {
		R"(getsid\(pid=[0-9]+\) = [0-9]+ \(sid\))"
	}},
	TestSpec{"getids", "setsid", {
		R"(setsid\(\) = [0-9]+ \(sid\))"
	}},
	TestSpec{"rlimit", "getrlimit", {
		R"(getrlimit\(resource=RLIMIT_AS, limit=\{rlim_cur=(RLIM_INFINITY|[0-9]+), rlim_max=(RLIM_INFINITY|[0-9]+)\}\) = 0)"
	}},
	TestSpec{"rlimit", "setrlimit", {
		R"(setrlimit\(resource=RLIMIT_AS, limit=\{rlim_cur=RLIM_INFINITY, rlim_max=RLIM_INFINITY\}\) = [0-9]+)"
	}},
	TestSpec{"rlimit", "prlimit64", {
		R"(prlimit64\(pid=[0-9]+, resource=RLIMIT_AS, limit=NULL, old_limit=\{rlim_cur=[0-9* ]+, rlim_max=(RLIM_INFINITY|[0-9]+)\}\) = 0)"
	}},
	TestSpec{"robust_list", "get_robust_list", {
		R"(get_robust_list\(tid=[0-9]+, head=0x[0-9a-f]+ → \[0x[0-9a-f]+\], sizep=0x[0-9a-f]+ → \[[0-9]+\]\) = 0)"
	}},
	TestSpec{"robust_list", "set_robust_list", {
		R"(set_robust_list\(head=0x[0-9a-f]+, size=[0-9]+\) = 0)"
	}},
	TestSpec{"mmap", "mmap,mmap2", {
		R"(mmap(2)?\(hint=0x[0-9a-f]+, len=[0-9a-f]+, prot=0x[0-9a-f]+ \(PROT_READ\|PROT_EXEC\), flags=0x[0-9a-f]+ \(MAP_PRIVATE\|MAP_ANONYMOUS\), fd=-1, offset=[0-9a-f]+\) = 0x[0-9a-f]+)",
		NEW_MMAP
	}},
	TestSpec{"mmap", "mprotect", {
		R"(mprotect\(addr=0x[0-9a-f]+, length=[0-9]+, prot=0x2 \(PROT\_WRITE\)\) = [0-9]+)"
	}},
	TestSpec{"mmap", "munmap", {
		R"(munmap\(addr=0x[0-9a-f]+, len=[0-9]+\) = 0)"
	}},
#ifdef CLUES_HAVE_OPEN
	TestSpec{{}, "open", {
		R"(open\(filename="[^"]+", flags=0x40 \(O_RDONLY\|O_CREAT\), mode=0o[0-7]+ \(rwxr-xr-x\)\) = [0-9])"
	}},
#endif
	TestSpec{"open", "openat", {
		R"(openat\(fd=AT_FDCWD, filename="[^"]+", flags=0x[0-9a-f]+ \(O_RDONLY\|O_DIRECTORY[^\)]*\)\) = [0-9]+)"
	}},
	TestSpec{{}, "read", {
		R"(read\(fd={fd}, buf={string}, count={decimal}\) = {decimal})",
		/* failure to read should not show buffer contents */
		R"(read\(fd={fd}, buf={addr}, count={decimal}\) = [0-9]+.*errno)"
	}},
	TestSpec{"read", "pread64", {
		R"(pread64\(fd=[0-9]+, buf={string}, count=[0-9]+, offset=[0-9]+\) = [0-9]+)"
	}},
	TestSpec{"read", "readv", {
		R"(readv\(fd=[0-9]+, iov=\[\{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}, \{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}\], iovcnt=[0-9]+\) = [0-9]+ \(bytes\))",
		R"(readv\(fd=[0-9]+, iov=\[\{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}, \{iov_base=0x[0-9a-f]+, iov_len=[0-9]+\}\], iovcnt=[0-9]+\) = [0-9]+ \(bytes\))"

	}},
	TestSpec{"read", "preadv", {
		R"(preadv\(fd=[0-9]+, iov=\[\{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}, \{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}], iovcnt=[0-9]+, offset=[0-9]+\) = [0-9]+ \(bytes\))"
	}},
	TestSpec{"read", "preadv2", {
		R"(preadv2\(fd=[0-9]+, iov=\[\{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}, \{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}], iovcnt=[0-9]+, offset=[0-9]+, flags=0x[0-9a-f]+ \(RWF_[A-Z]+\)\) = [0-9]+ \(bytes\))"
	}},
	TestSpec{"sigaction", "rt_sigaction", {
		R"(rt_sigaction\(signum=SIGCHLD, sigaction=\{handler=0x[0-9a-f]+, mask=\{SIGUSR1\}, flags=SA_RESETHAND\|SA_RESTART(\|SA_RESTORER)?, restorer=(0x[0-9a-f]+|NULL)\}, old_action=\{handler=SIG_DFL, mask=\{\}, flags=[0-9]+, restorer=NULL\}, sigset_size=8\) = [0-9]+)"
	}},
	TestSpec{"sigprocmask", "rt_sigprocmask", {
		R"(rt_sigprocmask\(sigsetop=SIG_BLOCK, new mask=\{SIGUSR1\}, old mask=\{\}, sigset_size=8\) = [0-9]+)"
	}},
	TestSpec{{}, "set_tid_address", {
		R"(set_tid_address\(addr=0x[0-9a-f]+\) = [0-9]+)"
	}},
	TestSpec{{}, "tgkill", {
		R"(tgkill\(pid=[0-9]+, tid=[0-9]+, signum=.*[0-9]+.*\) = [0-9]+)"
	}},
	TestSpec{{}, "wait4", {
		R"(wait4\(pid=[0-9]+, wstatus=0x[0-9a-f]+ → [WIFEXITED && WEXITSTATUS == [0-9]+], options=0x[0-9a-f]+ \(WCONTINUED\), rusage=\{utime=\{[0-9]+s, [0-9]+us\}, stime=\{[0-9]+s, [0-9]+us\}, maxrss=[0-9]+, ixrss=[0-9]+, idrss=[0-9]+, isrss=[0-9]+, minflt=[0-9]+, majflt=[0-9]+, nswap=[0-9]+, inblock=[0-9]+, oublock=[0-9]+, msgsnd=[0-9]+, msgrcv=[0-9]+, nsignals=[0-9]+, nvcsw=[0-9]+, nivcsw=[0-9]+\}\) = [0-9]+)"
	}},
	TestSpec{{}, "write", {
		R"(write\(fd=[0-9]+, buf="[^"]+", count=[0-9]+\) = [0-9]+)"
	}},
	TestSpec{"write", "writev", {
		R"(writev\(fd=[0-9]+, iov=\[\{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}, \{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}\], iovcnt=[0-9]+\) = [0-9]+ \(bytes\))"
	}},
	TestSpec{"write", "pwritev", {
		R"(pwritev\(fd=[0-9]+, iov=[\{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}, \{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}], iovcnt=[0-9]+, offset=[0-9]+\) = [0-9]+ \(bytes\))"
	}},
	TestSpec{"write", "pwritev2", {
		R"(pwritev2\(fd=[0-9]+, iov=\[\{iov_base=0x[0-9a-f]+ → \["[^"]+"\], iov_len=[0-9]+\}, \{iov_base=0x[0-9a-f]+ → \["123456"\], iov_len=[0-9]+\}], iovcnt=[0-9]+, offset=[0-9]+, flags=0x[0-9]+ \(RWF_[A-Z]+\)\) = [0-9]+ \(bytes\))"
	}},
	TestSpec{"write", "pwrite64", {
		R"(pwrite64\(fd=[0-9]+, buf="[^"]+", count=[0-9]+, offset=[0-9]+\) = [0-9]+)"
	}},
	TestSpec{{}, "lseek", {
		R"(lseek\(fd=[0-9]+, offset=(-)?[0-9]+, whence=SEEK_[A-Z]+\) = [0-9]+ \(offset\))"
	}},
	TestSpec{"robust_list", "rseq", {
		R"(rseq\(rseq=\{cpu_id_start=[0-9]+, cpu_id=[0-9]+, rseq_cs=(NULL|0x[0-9a-f]+), flags=0x[0-9a-f]+ \(.*\), node_id=[0-9]+, mm_cid=[0-9]+\}, rseq_len=[0-9]+, flags=0x[0-9a-f]+ \(.*\), signature=0x[0-9a-f]+\) = 0 \(success\))"
	}},
	TestSpec{{}, "prctl", {
			R"(prctl\(op=PR_CAPBSET_DROP, cap=CAP_[A-Z_]+\) = [0-9]+.*\))",
			R"(prctl\(op=PR_CAPBSET_READ, cap=CAP_[A-Z_]+\) = {bool})",
			R"(prctl\(op=PR_CAP_AMBIENT, subop=PR_CAP_AMBIENT_RAISE, cap=CAP_[A-Z_]+\) = [0-9]+ .*)",
			R"(prctl\(op=PR_CAP_AMBIENT, subop=PR_CAP_AMBIENT_LOWER, cap=CAP_[A-Z_]+\) = 0 \(success\))",
			R"(prctl\(op=PR_CAP_AMBIENT, subop=PR_CAP_AMBIENT_IS_SET, cap=CAP_[A-Z_]+\) = false \(bool\))",
			R"(prctl\(op=PR_CAP_AMBIENT, subop=PR_CAP_AMBIENT_CLEAR_ALL\) = 0 \(success\))",
			R"(prctl\(op=PR_SET_CHILD_SUBREAPER, state={bool}\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_CHILD_SUBREAPER, subreaper={addr} → \[{decimal}\]\) = 0 \(success\))",
			R"(prctl\(op=PR_SET_DUMPABLE, state={bool}\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_DUMPABLE\) = {bool})",
			R"(prctl\(op=PR_GET_IO_FLUSHER\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_IO_FLUSHER, state={bool}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_GET_KEEPCAPS\) = {bool})",
			R"(prctl\(op=PR_SET_KEEPCAPS, state={bool}\) = 0 \(success\))",
			R"(prctl\(op=PR_MCE_KILL, subop=PR_MCE_KILL_CLEAR\) = 0 \(success\))",
			R"(prctl\(op=PR_MCE_KILL, subop=PR_MCE_KILL_SET, policy=PR_MCE_KILL_EARLY\) = 0 \(success\))",
			R"(prctl\(op=PR_MCE_KILL_GET\) = PR_MCE_KILL_EARLY \(policy\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_START_CODE, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_END_CODE, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_START_DATA, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_END_DATA, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_START_STACK, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_START_BRK, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_BRK, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_ARG_START, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_ARG_END, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_ENV_START, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_ENV_END, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_AUXV, addr={addr}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_EXE_FILE, fd={fd}\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_MAP, map=\{start_code={addr}, end_code={addr}, start_data={addr}, end_data={addr}, start_brk={addr}, brk={addr}, start_stack={addr}, arg_start={addr}, arg_end={addr}, env_start={addr}, env_end={addr}, auxv={addr}, auxv_size={decimal}, exe_fd={fd}\}, size={decimal}\) = [0-9]+)",
			/* this can fail with EPERM if CONFIG_CHECKPOINT_RESTORE is not set in the kernel */
			R"(prctl\(op=PR_SET_MM, subop=PR_SET_MM_MAP_SIZE, size={addr} → \[{decimal}\]\) = (0 \(success\)|.*EPERM))",
			R"(prctl\(op=PR_SET_VMA, attr=PR_SET_VMA_ANON_NAME, addr={addr}, size={decimal}, name={string}\) = {decimal})",
#ifndef __SANITIZE_ADDRESS__
			R"(prctl\(op=PR_SET_VMA, attr=PR_SET_VMA_ANON_NAME, addr={addr}, size={decimal}, name=NULL\) = {decimal})",
#endif
			R"(prctl\(op=PR_SET_NAME, name="new name"\) = 0 \(success\))",
			/* avoid internal ASAN BUG */
			R"(prctl\(op=PR_GET_NAME, name="new name"\) = 0 \(success\))",
			R"(prctl\(op=PR_SET_NO_NEW_PRIVS, state={bool}\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_NO_NEW_PRIVS\) = {bool})",
			R"(prctl\(op=PR_SET_PDEATHSIG, signum=SIGSEGV\) = 0)",
			R"(prctl\(op=PR_GET_PDEATHSIG, sig={addr} → \[SIGSEGV\]\) = 0)",
			R"(prctl\(op=PR_SET_PTRACER, pid={pid}\) = 0 \(success\))",
			R"(prctl\(op=PR_SET_PTRACER, pid=PR_SET_PTRACER_ANY\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_SECCOMP\) = 0 \(mode\))",
			R"(prctl\(op=PR_SET_SECCOMP, mode=SECCOMP_MODE_FILTER, filter=\{len={decimal}, filter={addr} → \[\{code=0x0005, jt=0, jf=0, k=0xa\}, \{code=0x0005, jt=0, jf=0, k=0x14\}\]\}\) = 22 \(EINVAL\))",
			R"(prctl\(op=PR_SET_SECUREBITS, bits={hex} \(SECBIT_NOROOT|SECBIT_NO_CAP_AMBIENT_RAISE\)\) = 1 \(EPERM\) \(errno\))",
			R"(prctl\(op=PR_GET_SECUREBITS\) = {hex} \(SECBIT_KEEP_CAPS\) \(bits\))",
			/* in some environments it is forbidden to disable this */
			R"(prctl\(op=PR_SET_SPECULATION_CTRL, misfeature=PR_SPEC_INDIRECT_BRANCH, setting=0x8 \(PR_SPEC_FORCE_DISABLE\)\) = (0 \(success\)|1 \(EPERM\)|19 \(ENODEV\)))",
			R"(prctl\(op=PR_GET_SPECULATION_CTRL, misfeature=PR_SPEC_INDIRECT_BRANCH\) = ({hex} \(PR_[A-Z]+.*\) \(setting\)|19 \(ENODEV\)))",
#ifdef COSMOS_X86
			R"(prctl\(op=PR_SET_SYSCALL_USER_DISPATCH, mode=PR_SYS_DISPATCH_ON, offset={addr}, size={decimal}, switch={addr}\) = 0 \(success\))",
			R"(prctl\(op=PR_SET_SYSCALL_USER_DISPATCH, mode=PR_SYS_DISPATCH_OFF\) = 0 \(success\))",
#endif
			R"(prctl\(op=PR_SET_TAGGED_ADDR_CTRL, mode=PR_TAGGED_ADDR_ENABLE\) = (0|22))",
			R"(prctl\(op=PR_GET_TAGGED_ADDR_CTRL\) = (22|PR_TAGGED_ADDR_ENABLE))",
			R"(prctl\(op=PR_TASK_PERF_EVENTS_ENABLE\) = 0)",
			R"(prctl\(op=PR_TASK_PERF_EVENTS_DISABLE\) = 0)",
#ifdef PR_THP_DISABLE_EXCEPT_ADVISED
			R"(prctl\(op=PR_SET_THP_DISABLE, thp_disable=true, flags=0x2 \(PR_THP_DISABLE_EXCEPT_ADVISED\)\) = 0 \(success\))",
#endif
			R"(prctl\(op=PR_GET_THP_DISABLE\) = (DISABLED_EXCEPT_ADVISED|UNSPECIFIED) \(config\))",
			R"(prctl\(op=PR_SET_THP_DISABLE, thp_disable=true, flags=0x0 \(\)\) = 0 \(success\))",
			R"(prctl\(op=PR_SET_THP_DISABLE, thp_disable=false\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_TID_ADDRESS, addrp={addr} → \[{addr}\]\) = (22|0))",
			R"(prctl\(op=PR_SET_TIMERSLACK, slack={decimal}\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_TIMERSLACK\) = {decimal} \(slack\))",
			R"(prctl\(op=PR_SET_TIMING, mode=PR_TIMING_STATISTICAL\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_TIMING\) = PR_TIMING_STATISTICAL \(mode\))",
			R"(prctl\(op=PR_SET_TSC, access=PR_TSC_ENABLE\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_TSC, access={addr} → [PR_TSC_ENABLE]\) = 0 \(success\))",
			R"(prctl\(op=PR_SET_MDWE, mask={hex} \(PR_MDWE_REFUSE_EXEC_GAIN|PR_MDWE_NO_INHERIT\)\) = 0 \(success\))",
			R"(prctl\(op=PR_GET_MDWE\) = {hex} \(PR_MDWE_REFUSE_EXEC_GAIN|PR_MDWE_NO_INHERIT\) \(mask\))",
			R"(prctl\(op=PR_GET_AUXV, auxv={buffer}, size={decimal}\) = {decimal} \(bytes\))",
	}}, TestSpec{"fadvise", "fadvise64,fadvise64_64", {
#ifdef COSMOS_I386
		R"(fadvise64_64\(fd={fd}, offset=4294967328, offset=4294967300, advice=POSIX_FADV_SEQUENTIAL\) = 0 \(success\))",
		R"(fadvise64_64\(fd={fd}, offset=4294967424, offset=4294967360, advice=POSIX_FADV_RANDOM\) = 0 \(success\))",
#elif defined(COSMOS_X86_64)
		R"(fadvise64_64\(fd={fd}, offset=4294967424, offset=4294967360, advice=POSIX_FADV_RANDOM\) = 0 \(success\))",
#endif
#if defined(COSMOS_X86_64) || defined(COSMOS_AARCH64)
		R"(fadvise64\(fd={fd}, offset=4294967328, size=4294967300, advice=POSIX_FADV_SEQUENTIAL\) = 0 \(success\))",
#endif
	}},
	TestSpec{"uname", "uname,olduname,oldolduname", {
		R"(uname\(utsname=\{sysname="Linux", nodename={string}, release={string}, version={string}, machine={string}, domainname={string}\}\) = 0 \(success\))",
#ifdef COSMOS_X86
		R"(olduname\(utsname=\{sysname="Linux", nodename={string}, release={string}, version={string}, machine={string}\}\) = 0 \(success\))",
		R"(oldolduname\(utsname=\{sysname="Linux", nodename={string}, release={string}, version={string}, machine={string}\}\) = 0 \(success\))",
#endif
	}},
	TestSpec{"readlink", "readlink,readlinkat", {
#ifdef CLUES_HAVE_READLINK
		R"(readlink\(path={string}, buf="/our/test/symlink/content", bufsiz=4096\) = 25 \(bytes\))",
#endif
		R"(readlinkat\(fd={fd}, path="link", buf="/our/test/symlink/content", bufsiz=4096\) = 25 \(bytes\))",
	}},
	TestSpec{{}, "waitid", {
		R"(waitid\(idtype=P_PID, pid={pid}, infop=\{si_signo=SIGCHLD, si_code=1 \(CLD_EXITED\), si_pid={pid}, si_uid={uid}, si_status=10 \(exit code\), si_utime={decimal}, si_stime={decimal}\}, options=0x4 \(WEXITED\), rusage=NULL\) = 0 \(success\))",
		R"(waitid\(idtype=P_ALL, infop=\{si_signo=SIGCHLD, si_code=2 \(CLD_KILLED\), si_pid={pid}, si_uid={uid}, si_status=9 \(SIGKILL\), si_utime={decimal}, si_stime={decimal}\}, options=0x4 \(WEXITED\), rusage=NULL\) = 0 \(success\))",
	}},
#ifdef COSMOS_X86
	TestSpec{{}, "waitpid", {
		R"(waitpid\(pid={pid}, wstatus={addr} → [WIFEXITED && WEXITSTATUS == 10], options=0x8 \(WCONTINUED\)\) = {pid} \(pid\))",
	}},
#endif
	TestSpec{"pidfd", "pidfd_open", {
		R"(pidfd_open\(pid={pid}, flags=0x800 \(PIDFD_NONBLOCK\)\) = {fd} \(fd\))",
	}},
	TestSpec{"pidfd", "pidfd_getfd", {
		R"(pidfd_getfd\(fd={fd}, fd=0, flags=0\) = {fd} \(fd\))",
	}},
	TestSpec{"pidfd", "pidfd_send_signal", {
		R"(pidfd_send_signal\(fd={pid}, signum=SIGKILL, infop=NULL, flags={hex} {bitlabels}\) = 0 \(success\))",
	}},
	TestSpec{"eventfd", "eventfd,eventfd2", {
#ifdef SYS_eventfd
		R"(eventfd\(initval=10\) = 3 \(fd\))",
#endif
		R"(eventfd2\(initval=10, flags=0x80000 \(EFD_CLOEXEC\)\) = 3 \(fd\))",
	}},
#ifdef CLUES_HAVE_PIPE1
	TestSpec{{}, "pipe", {
		R"(pipe\(pipefd=0x[0-9a-f]+ → \[[0-9]+, [0-9]+\]\) = 0)"
	}},
#endif
	TestSpec{"pipe", "pipe2", {
		R"(pipe2\(pipefd=0x[0-9a-f]+ → \[[0-9]+, [0-9]+\], flags=0x[0-9a-f]+ \(O_CLOEXEC\|O_DIRECT\)\) = 0)"
	}},
	TestSpec{{}, "umask", {
		R"(umask\(mask=0o077 \(---rwxrwx\)\) = 0o027 \(----w-rwx\) \(old_mask\))",
	}},
#ifdef CLUES_HAVE_FORK
	TestSpec{{}, "fork", {
		R"(fork\(\) = [0-9])"
	}},
#endif
	TestSpec{"statfs", "statfs,fstatfs", {
		R"(statfs\(path="/proc", buf=\{f_type=PROC, f_bsize=4096, f_blocks=0, f_bfree=0, f_bavail=0, f_files=0, f_ffree=0, f_fsid={decimal}:{decimal}, f_namelen=255, f_frsize=4096, f_flags={bitmask} {bitlabels}\}\) = 0 \(success\))",
		R"(fstatfs\(fd=3, buf=\{f_type=PROC, f_bsize=4096, f_blocks=0, f_bfree=0, f_bavail=0, f_files=0, f_ffree=0, f_fsid={decimal}:{decimal}, f_namelen=255, f_frsize=4096, f_flags={bitmask} {bitlabels}\}\) = 0 \(success\))",
	}},
#ifdef COSMOS_I386
	TestSpec{"statfs", "statfs64,fstatfs64", {
		R"(statfs64\(path="/proc", size=84, buf=\{f_type=PROC, f_bsize=4096, f_blocks=0, f_bfree=0, f_bavail=0, f_files=0, f_ffree=0, f_fsid={decimal}:{decimal}, f_namelen=255, f_frsize=4096, f_flags={bitmask} {bitlabels}\}\) = 0 \(success\))",
		R"(fstatfs64\(fd=3, size=84, buf=\{f_type=PROC, f_bsize=4096, f_blocks=0, f_bfree=0, f_bavail=0, f_files=0, f_ffree=0, f_fsid={decimal}:{decimal}, f_namelen=255, f_frsize=4096, f_flags={bitmask} {bitlabels}\}\) = 0 \(success\))",
	}},
#endif
	TestSpec{"signalfd", "signalfd,signalfd4", {
#ifdef COSMOS_X86
		R"(signalfd\(fd=-1, mask=\{SIGINT, SIGUSR1, SIGUSR2\}, sigset_size={decimal}\) = 3 \(fd\))",
		R"(signalfd\(fd=3, mask=\{SIGINT, SIGUSR2\}, sigset_size={decimal}\) = 3 \(fd\))",
#endif
		R"(signalfd4\(fd=-1, mask=\{SIGINT, SIGUSR1\}, sigset_size={decimal}, flags=0x80000 \(SFD_CLOEXEC\)\) = 3 \(fd\))",
		R"(signalfd4\(fd=3, mask=\{SIGINT, SIGUSR1, SIGUSR2\}, sigset_size={decimal}, flags=0x0 \(\)\) = 3 \(fd\))",
	}},
#ifdef SYS_select
	TestSpec{"select", "select,newselect", {
		R"((new)?select\(nfds=5, readfds=\[3\] → \[\], writefds=\[4\] → \[4\], exceptfds=NULL, timeout=\{50s, 100us\} → left: \{{decimal}s, {decimal}us\}\) = 1 \(nready\))",
#	ifdef COSMOS_I386
		R"(select\(args=\{nfds=5, readfds=\[3\] → \[\], writefds=\[4\] → \[4\], exceptds=NULL, timeout=\{50s, 100us\} → left: \{{decimal}s, {decimal}us\}\}\) = 1 \(nready\))",
#	endif
	}},
#endif
	TestSpec{"select", "pselect6,pselect6_time64", {
		R"(pselect6\(nfds=5, readfds=\[3\] → \[\], writefds=\[4\] → \[4\], exceptfds=NULL, timeout=\{50s, 100ns\} → left: \{49s, {decimal}ns\}, sigset_argpack=\{sigmask=\{SIGINT, SIGQUIT\}, sigsetsize=8\}\) = 1 \(nready\))",
#	ifdef COSMOS_I386
		R"(pselect6_time64\(nfds=5, readfds=\[3\] → \[\], writefds=\[4\] → \[4\], exceptfds=NULL, timeout=\{50s, 100ns\} → left: \{49s, {decimal}ns\}, sigset_argpack=\{sigmask=\{SIGINT, SIGQUIT\}, sigsetsize=8\}\) = 1 \(nready\))",
#	endif
	}},
	TestSpec{"epoll", "epoll_create,epoll_create1,epoll_ctl", {
#ifdef SYS_epoll_create
		R"(epoll_create\(size=128\) = 3 \(fd\))",
#endif
		R"(epoll_create1\(flags=0x80000 \(EPOLL_CLOEXEC\)\) = 3 \(fd\))",
		R"(epoll_ctl\(epfd=3, op=EPOLL_CTL_ADD, fd=0, event=\{events=0x11 \(EPOLLHUP|EPOLLIN\), data=0x1267\}\) = 0 \(success\))",
	}},
	TestSpec{"epoll", "epoll_wait,epoll_pwait,epoll_pwait2", {
#ifdef SYS_epoll_wait
		R"(epoll_wait\(epfd=3, events=\[\{events=0x1 \(EPOLLIN\), data=0x1267\}, \{events=0x4 \(EPOLLOUT\), data=0x32f\}\], n=3, timeout=10\) = 2 \(nready\))",
#endif
		R"(epoll_pwait\(epfd=3, events=\[\{events=0x1 \(EPOLLIN\), data=0x1267\}, \{events=0x4 \(EPOLLOUT\), data=0x32f\}\], n=3, timeout=10, sigset=\{SIGINT, SIGTERM\}, sigset_size=8\) = 2 \(nready\))",
		R"(epoll_pwait2\(epfd=3, events=\[\{events=0x1 \(EPOLLIN\), data=0x1267\}, \{events=0x4 \(EPOLLOUT\), data=0x32f\}\], n=3, timeout=\{0s, 10000ns\}, sigset=\{SIGINT, SIGTERM\}, sigset_size=8\) = 2 \(nready\))",
	}},
	TestSpec{"poll", "poll,ppoll,ppoll_time64", {
		R"(poll\(fds=\[\{fd=3, events=0x2001 \(POLLIN|POLLRDHUP\), revents=0x1 \(POLLIN\)\}, \{fd=4, events=0x14 \(POLLOUT|POLLHUP\), revents=0x4 \(POLLOUT\)\}\], nfds=2, timeout=100\) = 2 \(nready\)\))",
		R"(ppoll\(fds=\[\{fd=3, events=0x2001 \(POLLIN|POLLRDHUP\), revents=0x1 \(POLLIN\)\}, \{fd=4, events=0x14 \(POLLOUT|POLLHUP\), revents=0x4 \(POLLOUT\)\}\], nfds=2, timeout=\{0s, 10000ns\} → left: \{0s, {decimal}ns\}, sigset=\{SIGUSR1\}, sigset_size=8\) = 2 \(nready\)\))",
#ifdef SYS_ppoll_time64
		R"(ppoll_time64\(fds=\[\{fd=3, events=0x2001 \(POLLIN|POLLRDHUP\), revents=0x1 \(POLLIN\)\}, \{fd=4, events=0x14 \(POLLOUT|POLLHUP\), revents=0x4 \(POLLOUT\)\}\], nfds=2, timeout=\{0s, 10000ns\} → left: \{0s, {decimal}ns\}, sigset=\{SIGUSR1\}, sigset_size=8\) = 2 \(nready\)\))",
#endif
	}},
	TestSpec{"dup", "dup,dup2,dup3", {
		R"(dup\(oldfd=0\) = 3 \(fd\))",
#ifdef SYS_dup2
		R"(dup2\(oldfd=3, newfd=50\) = 50 \(fd\))",
#endif
		R"(dup3\(oldfd=3, newfd=100, flags=0x80000 \(O_CLOEXEC\)\) = 100 \(fd\))",
	}},
	TestSpec{"cwd", "getcwd,chdir,fchdir", {
		R"(chdir\(cwd="/tmp"\) = 0 \(success\))",
		R"(getcwd\(path="/tmp", size=4096\) = 5 \(length\))",
		R"(fchdir\(fd=3\) = 0 \(success\))",
	}},
	TestSpec{"socket", "socket,bind,connect,listen,accept,accept4,shutdown,getpeername,getsockname,recvfrom,sendto,sendmsg,recvmsg,sendmmsg,recvmmsg", {
		R"(socket\(domain=AF_UNIX, type=0x1 \(SOCK_STREAM\), prot=0\) = 3 \(fd\))",
		R"(socket\(domain=AF_INET6, type=0x2 \(SOCK_DGRAM\), prot=IPPROTO_UDP\) = 3 \(fd\))",
		R"(socket\(domain=AF_NETLINK, type=0x3 \(SOCK_RAW\), prot=NETLINK_ROUTE\) = 3 \(fd\))",
		R"(socket\(domain=AF_PACKET, type=0x3 \(SOCK_RAW\), prot=ETH_P_DIAG\) = 1 \(EPERM\) \(errno\))",
		R"(bind\(sockfd=3, addr=\{family=AF_UNIX, path=\"@testsocket\"\}, addrlen=14\) = 0 \(success\))",
		R"(bind\(sockfd=3, addr=\{family=AF_INET6, port=1234, flowinfo=4321, addr=\"::1\", scope_id=0\}, addrlen=28\) = 0 \(success\))",
		R"(bind\(sockfd=3, addr=\{family=AF_INET, port=1234, addr=\"127.0.0.1\"\}, addrlen=16\) = 0 \(success\))",
		R"(connect\(sockfd=4, addr=\{family=AF_UNIX, path="@testsocket"\}, addrlen=14\) = 0 \(success\))",
		R"(connect\(sockfd=4, addr=\{family=AF_INET6, port=1234, flowinfo=4321, addr="::1", scope_id=0\}, addrlen=28\) = 0 \(success\))",
		R"(connect\(sockfd=4, addr=\{family=AF_INET, port=1234, addr="127.0.0.1"\}, addrlen=16\) = 0 \(success\))",
		R"(listen\(sockfd=3, backlog=15\) = 0 \(success\))",
#ifdef SYS_accept
		R"(accept\(sockfd=3, addr=\{family=AF_UNIX, path="<unnamed>"\}, addrlen=110 → 2\) = 4 \(fd\))",
#endif
		R"(accept4\(sockfd=3, addr=\{family=AF_UNIX, path="<unnamed>"\}, addrlen=110 → 2, flags=0x80000 \(SOCK_CLOEXEC\)\) = {fd} \(fd\))",
		R"(shutdown\(sockfd={fd}, how=SHUT_RDWR\) = 0 \(success\))",
		R"(getsockname\(sockfd={fd}, addr=\{family=AF_UNIX, path="@testsocket"\}, addrlen=110 → 14\) = 0 \(success\))",
		R"(getpeername\(sockfd={fd}, addr=\{family=AF_UNIX, path="<unnamed>"\}, addrlen=110 → 2\) = 0 \(success\))",
		R"(sendto\(sockfd={fd}, buf="test message", count=12, flags=0x4000 \(MSG_NOSIGNAL\), addr=NULL, addrlen=0\) = 12 \(bytes\))",
		R"(recvfrom\(sockfd={fd}, buf="test message", count=1024, flags=0x4 \(MSG_DONTROUTE\), addr=NULL, addrlen=NULL\) = 12 \(bytes\))",
		R"(sendmsg\(sockfd={fd}, msg=\{msg_name=NULL, msg_namelen=0, msg_iov=\[\{iov_base={addr} → \["*"\], iov_len=1\}\], msg_iovlen=1, msg_control=\[\{cmsg_len=8, cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=\[0, 1\]\}\], msg_controllen=20, msg_flags=0x0 \(\)\}, flags=0x0 \(\)\) = 1 \(written\))",
		R"(recvmsg\(sockfd={fd}, msg=\{msg_name=NULL, msg_namelen=0, msg_iov=\[\{iov_base={addr} → \["*"\], iov_len=1\}\], msg_iovlen=1, msg_control=\[\{cmsg_len=8, cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=\[6, 7\]\}\], msg_controllen=1024 → 20, msg_flags=0x40000000 \(MSG_CMSG_CLOEXEC\)\}, flags=0x40000000 \(MSG_CMSG_CLOEXEC\)\) = 1 \(read\))",
		R"(sendmsg\(sockfd={fd}, msg=\{msg_name=\{family=AF_UNIX, path="@sendsocket"\}, msg_namelen=14, msg_iov=\[\{iov_base={addr} → \["test message"\], iov_len=12\}\], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0x0 \(\)\}, flags=0x4000 \(MSG_NOSIGNAL\)\) = 12 \(written\))",
		R"(recvmsg\(sockfd={fd}, msg=\{msg_name=\{family=AF_UNIX, path="@testsocket"\}, msg_namelen=110 → 14, msg_iov=\[\{iov_base={addr} → \["test message"\], iov_len=1024\}\], msg_iovlen=1, msg_control=\[\{cmsg_len=12, cmsg_level=SOL_SOCKET, cmsg_type=SCM_CREDENTIALS, cmsg_data=\{pid={pid}, uid={uid}, gid={gid}\}\}\], msg_controllen=1024 → 24, msg_flags=0x0 \(\)\}, flags=0x4000 \(MSG_NOSIGNAL\)\) = 12 \(read\))",
		R"(sendmmsg\(sockfd={fd}, msgvec=\[\{msg_hdr=\{msg_name=\{family=AF_UNIX, path="@sendsocket"\}, msg_namelen=14, msg_iov=\[\{iov_base={addr} → \["1: test message 1"\], iov_len=17\}\], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0x0 \(\)\}, msg_len=17\}, \{msg_hdr=\{msg_name=NULL, msg_namelen=0, msg_iov=\[\{iov_base={addr} → \["2: test message 2"\], iov_len=17\}\], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0x0 (\\)\}, msg_len=17\}\], num_msgs=2, flags=0x4000 \(MSG_NOSIGNAL\)\) = 2 \(num_updated\))",
		R"(recvmmsg\(sockfd=4, msgvec=\[\{msg_hdr=\{msg_name=\{family=AF_UNIX, path="@testsocket"\}, msg_namelen=110 → 14, msg_iov=\[\{iov_base={addr} → ["1: test message 1"], iov_len=1024}], msg_iovlen=1, msg_control=\[\{cmsg_len=12, cmsg_level=SOL_SOCKET, cmsg_type=SCM_CREDENTIALS, cmsg_data=\{pid={pid}, uid={uid}, gid={gid}}}], msg_controllen=1024 → 32, msg_flags=0x0 \(\)\}, msg_len=17\}, \{msg_hdr=\{msg_name=NULL, msg_namelen=0, msg_iov=\[\{iov_base={addr} → \["2: test message 2"\], iov_len=1024\}\], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0x8 \(MSG_CTRUNC\)\}, msg_len=17\}\], num_msgs=2, flags=0x4000 \(MSG_NOSIGNAL\), timeout=\{10s, 512ns\} → left: \{{decimal}s, {decimal}ns\}\) = 2 \(num_received\))",
		R"(socket\(domain=AF_NETLINK, type=0x2 \(SOCK_DGRAM\), prot=NETLINK_USERSOCK\) = {fd} \(fd\))",
		R"(getsockname\(sockfd={fd}, addr=\{family=AF_NETLINK, nl_pad=0, nl_pid={decimal}, nl_groups=0\}, addrlen=12 → 12\) = 0 \(success\))",
		R"(socket\(domain=AF_PACKET, type=0x2 \(SOCK_DGRAM\), prot=ETH_P_REALTEK\) = 1 \(EPERM\) \(errno\))",
	}},
	TestSpec{"socket", "socketpair", {
		R"(socketpair\(domain=AF_UNIX, type=0x1 \(SOCK_STREAM\), prot=0, sv=\[3, 4\]\) = 0 \(success\))",
	}},
	TestSpec{{"sockopt", "--avoid-socketcall"}, "getsockopt,setsockopt", {
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_BROADCAST, optval={addr} → \[0\], optlen={addr} → \[4\]\) = 0 \(success\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_BROADCAST, optval={addr} → \[1\], optlen=4\) = 0 \(success\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_PEEK_OFF, optval={addr} → \[13\], optlen=4\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_PEEK_OFF, optval={addr} → \[13\], optlen={addr} → \[4\]\) = 0 \(success\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_BINDTODEVICE, optval="lo", optlen=3\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_BINDTODEVICE, optval="lo", optlen={addr}: \[16\] → \[3\]\) = 0 \(success\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_ATTACH_FILTER, filter=\{len=1, filter={addr} → \[\{code=0x0006, jt=0, jf=0, k=0x0\}\]\}, optlen=16\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_GET_FILTER, filter=\{len=1, filter={addr} → \[\{code=0x0006, jt=0, jf=0, k=0x0\}\]\}, optlen={addr} → \[1\]\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_DOMAIN, domain={addr} → \[AF_INET\], optlen={addr} → \[4\]\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_TYPE, type={addr} → \[SOCK_DGRAM\], optlen={addr} → \[4\]\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_ERROR, errno={addr} → \[EOK\], optlen={addr} → \[4\]\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_PROTOCOL, optval=IPPROTO_UDP, optlen={addr} → \[4\]\) = 0 \(success\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_LINGER, linger=\{l_onoff=1, l_linger=12\}, optlen=8\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_LINGER, linger=\{l_onoff=1, l_linger=12\}, optlen={addr} → [8]\) = 0 \(success\))"
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_PEERCRED, optval=\{pid={pid}, uid={uid}, gid={gid}\}, optlen={addr} → [12]\) = 0 \(success\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_PEERCRED, optval={addr}, optlen=12\) = 92 \(ENOPROTOOPT\) \(errno\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_ATTACH_BPF, fd={addr} → [10], optlen=4\) = 9 \(EBADF\) \(errno\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_ATTACH_BPF, optval={addr}, optlen={addr} → [4]\) = 92 \(ENOPROTOOPT\) \(errno\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_RCVTIMEO_OLD, optval=\{100s, 1000us\}, optlen=(8|16)\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_RCVTIMEO_OLD, optval=\{100s, 1000us\}, optlen={addr} → [(8|16)]\) = 0 \(success\))",
		R"(setsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_RCVTIMEO_NEW, optval=\{tv_sec=10, tv_usec=20\}, optlen=16\) = 0 \(success\))",
		R"(getsockopt\(sockfd={fd}, optlevel=SOL_SOCKET, optname=SO_RCVTIMEO_NEW, optval=\{tv_sec=10, tv_usec=1000\}, optlen={addr} → [16]\) = 0 \(success\))",
	}},
#ifdef COSMOS_I386
	TestSpec{"socket", "socketcall", {
		R"(socketcall\(call=SYS_SOCKET, args=\{domain=AF_INET6, type=0x2 \(SOCK_DGRAM\), prot=IPPROTO_UDP\}\) = 3 \(fd\))",
		R"(socketcall\(call=SYS_SOCKETPAIR, args=\{domain=AF_UNIX, type=0x2 \(SOCK_DGRAM\), prot=0, sv=\[4, 5\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_BIND, args=\{sockfd={fd}, sockaddr=\{family=AF_INET6, port=1234, flowinfo=4321, addr="::1", scope_id=0\}, addrlen=28\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_CONNECT, args=\{sockfd={fd}, sockaddr=\{family=AF_INET6, port=1234, flowinfo=4321, addr="::1", scope_id=0\}, addrlen=28\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_LISTEN, args=\{sockfd={fd}, backlog=15\}\) = 95 \(EOPNOTSUPP\) \(errno\))",
		R"(socketcall\(call=SYS_ACCEPT, args=\{sockfd={fd}, addr=\{family=AF_UNIX, path="<unnamed>"\}, addrlen=110 → 2\}\) = 4 \(fd\))",
		R"(socketcall\(call=SYS_ACCEPT4, args=\{sockfd={fd}, addr=\{family=AF_UNIX, path="<unnamed>"\}, addrlen=110 → 2, flags=0x800 \(SOCK_NONBLOCK\)\}\) = 4 \(fd\))",
		R"(socketcall\(call=SYS_SHUTDOWN, args=\{sockfd={fd}, how=SHUT_WR\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETPEERNAME, args=\{sockfd={fd}, addr=\{family=AF_INET6, port=1234, flowinfo=0, addr="::1", scope_id=0\}, addrlen=28 → 28\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKNAME, args=\{sockfd={fd}, addr=\{family=AF_INET6, port=1234, flowinfo=0, addr="::1", scope_id=0\}, addrlen=28 → 28\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_SEND, args=\{sockfd={fd}, buf="test message", count=12, flags=0x4000 \(MSG_NOSIGNAL\)\}\) = 12 \(bytes\))",
		R"(socketcall\(call=SYS_RECV, args=\{sockfd={fd}, buf="test message", count=1024, flags=0x4 \(MSG_DONTROUTE\)\}\) = 12 \(bytes\))",
		R"(socketcall\(call=SYS_SENDTO, args=\{sockfd={fd}, buf="test message", count=12, flags=0x4000 \(MSG_NOSIGNAL\), addr=\{family=AF_UNIX, path="@testsocket"\}, addrlen=14\}\) = 12 \(bytes\))",
		R"(socketcall\(call=SYS_RECVFROM, args=\{sockfd={fd}, buf="test message", count=1024, flags=0x4 \(MSG_DONTROUTE\), addr=\{family=AF_UNIX, path="@sendsocket"\}, addrlen=110 → 14\}\) = 12 \(bytes\))",
		R"(socketcall\(call=SYS_SENDMSG, args=\{sockfd={fd}, msg=\{msg_name=\{family=AF_UNIX, path="@sendsocket"\}, msg_namelen=14, msg_iov=\[\{iov_base={addr} → \["test message"\], iov_len=12\}\], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0x0 \(\)\}, flags=0x4000 \(MSG_NOSIGNAL\)\}\) = 12 \(written\))",
		R"(socketcall\(call=SYS_RECVMSG, args=\{sockfd={fd}, msg=\{msg_name=\{family=AF_UNIX, path="@testsocket"\}, msg_namelen=110 → 14, msg_iov=\[\{iov_base={addr} → \["test message"\], iov_len=1024\}\], msg_iovlen=1, msg_control=\[\{cmsg_len=12, cmsg_level=SOL_SOCKET, cmsg_type=SCM_CREDENTIALS, cmsg_data=\{pid={pid}, uid={uid}, gid={gid}\}\}\], msg_controllen=1024 → 24, msg_flags=0x0 \(\)\}, flags=0x4000 \(MSG_NOSIGNAL\)\}\) = 12 \(read\))",
		R"(socketcall\(call=SYS_SENDMMSG, args=\{sockfd={fd}, msgvec=\[\{msg_hdr=\{msg_name=\{family=AF_UNIX, path="@sendsocket"\}, msg_namelen=14, msg_iov=\[\{iov_base={addr} → ["1: test message 1"], iov_len=17\}]\, msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0x0 \(\)\}, msg_len=17\}, \{msg_hdr=\{msg_name=NULL, msg_namelen=0, msg_iov=\[\{iov_base={addr} → \["2: test message 2"\], iov_len=17\}\], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0x0 \(\)\}, msg_len=17\}\], num_msgs=2, flags=0x4000 \(MSG_NOSIGNAL\)\}\) = 2 \(num_updated\))",
		R"(socketcall\(call=SYS_RECVMMSG, args=\{sockfd={fd}, msgvec=\[\{msg_hdr=\{msg_name=\{family=AF_UNIX, path="@testsocket"\}, msg_namelen=110 → 14, msg_iov=\[\{iov_base={addr} → \["1: test message 1"\], iov_len=1024\}\], msg_iovlen=1, msg_control=\[\{cmsg_len=12, cmsg_level=SOL_SOCKET, cmsg_type=SCM_CREDENTIALS, cmsg_data=\{pid={pid}, uid={uid}, gid={gid}\}\}\]\, msg_controllen=1024 → 24, msg_flags=24\}, msg_len=17\}, \{msg_hdr=\{msg_name=NULL, msg_namelen=0, msg_iov=\[\{iov_base={addr} → \["2: test message 2"\], iov_len=1024\}\], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0\}, msg_len=17\}\], num_msgs=2, flags=0x4000 \(MSG_NOSIGNAL\), timeout=\{10s, 0ns\} → left: \{{decimal}s, {decimal}ns\}\}\) = 2 \(num_received\))",
	}},
	TestSpec{"sockopt", "socketcall", {
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_BROADCAST, optval={addr} → \[0\], optlen={addr} → \[4\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_BROADCAST, optval={addr} → \[1\], optlen=4\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_PEEK_OFF, optval={addr} → \[13\], optlen=4\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_PEEK_OFF, optval={addr} → \[13\], optlen={addr} → \[4\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_BINDTODEVICE, optval="lo", optlen=3\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_BINDTODEVICE, optval="lo", optlen={addr}: \[16\] → \[3\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_ATTACH_FILTER, optval=\{len=1, filter={addr} → \[\{code=0x0006, jt=0, jf=0, k=0x0\}\]\}, optlen=8\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_GET_FILTER, optval=\{len=1, filter={addr} → \[\{code=0x0006, jt=0, jf=0, k=0x0\}\]\}, optlen={addr} → \[1\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_DOMAIN, optval={addr} → \[AF_INET\], optlen={addr} → \[4\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_TYPE, optval={addr} → \[SOCK_DGRAM\], optlen={addr} → \[4\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_ERROR, optval={addr} → \[EOK\], optlen={addr} → \[4\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_PROTOCOL, optval=IPPROTO_UDP, optlen={addr} → \[4\]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_LINGER, optval=\{l_onoff=1, l_linger=12\}, optlen=8\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_LINGER, optval=\{l_onoff=1, l_linger=12\}, optlen={addr} → [8]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_PEERCRED, optval=\{pid={pid}, uid={uid}, gid={gid}\}, optlen={addr} → [12]\}\) = 0 \{success\})",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_PEERCRED, optval={addr}, optlen=12\}\) = 92 \(ENOPROTOOPT\) \(errno\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_ATTACH_BPF, optval={addr} → [10], optlen=4\}\) = 9 \(EBADF\) \(errno\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_ATTACH_BPF, optval={addr}, optlen={addr} → [4]\}\) = 92 \(ENOPROTOOPT\) \(errno\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_RCVTIMEO_OLD, optval=\{100s, 1000us\}, optlen=8\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_RCVTIMEO_OLD, optval=\{100s, 1000us\}, optlen={addr} → [8]\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_SETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_RCVTIMEO_NEW, optval=\{tv_sec=10, tv_usec=20\}, optlen=16\}\) = 0 \(success\))",
		R"(socketcall\(call=SYS_GETSOCKOPT, args=\{sockfd={fd}, level=SOL_SOCKET, optname=SO_RCVTIMEO_NEW, optval=\{tv_sec=10, tv_usec=1000\}, optlen={addr} → [16]\}\) = 0 \(success\))",
	}},
	TestSpec{"getids", "getuid32", {
		R"(getuid32\(\) = [0-9]+)"
	}},
	TestSpec{"getids", "geteuid32", {
		R"(geteuid32\(\) = [0-9]+)"
	}},
	TestSpec{"getids", "getgid32", {
		R"(getgid32\(\) = [0-9]+)"
	}},
	TestSpec{"getids", "getegid32", {
		R"(getegid32\(\) = [0-9]+)"
	}},
	TestSpec{"stat", "oldstat", {
		R"(oldstat\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_IFCHR\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, rdev=0x[0-9a-f]+:0x[0-9a-f]+, size=[0-9]+, atim=[0-9]+s, mtim=[0-9]+s, ctim=[0-9]+s\}\) = [0-9]+)"
	}},
	TestSpec{"stat", "oldfstat", {
			R"(oldfstat\(fd=[0-9]+, stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, rdev=0x[0-9a-f]+:0x[0-9a-f]+, size=[0-9]+, atim=[0-9]+s, mtim=[0-9]+s, ctim=[0-9]+s\}\) = 0)",
	}},
	TestSpec{"stat", "fstat", {
			R"(fstat\(fd=[0-9]+, stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, rdev=0x[0-9a-f]+:0x[0-9a-f]+, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = 0)",
	}},
	TestSpec{"stat", "fstat64", {
			R"(fstat64\(fd=[0-9]+, stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = 0)"
	}},
	TestSpec{"stat", "stat64", {
		R"(stat64\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_IFREG\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = [0-9]+)"
	}},
	TestSpec{"stat", "fstatat64", {
			R"(fstatat64\(fd=[0-9]+, string="os-release", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}, flags=0x800 \(AT_NO_AUTOMOUNT\)\) = 0)",
	}},
	TestSpec{{}, "stat", {
		R"(stat\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_IFCHR\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, rdev=0x[0-9a-f]+:0x[0-9a-f]+, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = [0-9]+)"
	}},
	TestSpec{"stat", "lstat", {
			R"(lstat\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, rdev=0x[0-9a-f]+:0x[0-9a-f]+, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = 0)"
	}},
	TestSpec{"stat", "lstat64", {
		R"(lstat64\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = 0)"
	}},
	TestSpec{"stat", "oldlstat", {
		R"(oldlstat\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, rdev=0x[0-9a-f]+:0x[0-9a-f]+, size=[0-9]+, atim=[0-9]+s, mtim=[0-9]+s, ctim=[0-9]+s\}\) = 0)"
	}},
	/* old mmap call on i386 */
	TestSpec{"mmap", "mmap", {
		R"(mmap\(args=\{hint=0x[0-9a-f]+, length=[0-9a-f]+, prot=0x[0-9a-f]+ \(PROT_READ\|PROT_EXEC\), flags=0x[0-9a-f]+ \(MAP_PRIVATE\|MAP_ANONYMOUS\), fd=-1, offset=[0-9]+\}\) = 0x[0-9a-f]+)"
	}},
	TestSpec{{}, "sigaction", {
		R"(sigaction\(signum=SIGUSR1, sigaction=\{handler=0x[0-9a-f]+, mask=\{SIGCHLD\}, flags=SA_RESETHAND\|SA_RESTART, restorer=NULL\}, old_action=\{handler=SIG_DFL, mask=\{\}, flags=[0-9]+, restorer=NULL\}\) = [0-9]+)"
	}},
	TestSpec{{}, "sigprocmask", {
		R"(sigprocmask\(sigsetop=SIG_BLOCK, new mask=\{SIGUSR1\}, old mask=\{SIGUSR1\}\) = [0-9]+)"
	}},
	TestSpec{"lseek", "llseek", {
		R"(llseek\(fd=[0-9]+, offset=[0-9]+, result=0x[0-9a-f]+ → \[[0-9]+\], whence=SEEK_[A-Z]+\) = 0)"
	}},
#else
	TestSpec{"stat", "fstat", {
			R"(fstat\(fd=[0-9]+, stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = 0)",
	}},
	TestSpec{"stat", "newfstatat", {
			R"(newfstatat\(fd=[0-9]+, string="os-release", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}, flags=0x800 \(AT_NO_AUTOMOUNT\)\) = 0)",
	}},
#	ifdef CLUES_HAVE_LSTAT
	TestSpec{"stat", "lstat", {
			R"(lstat\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_[A-Z]+\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = 0)"
	}},
#	endif
#	ifdef CLUES_HAVE_STAT
	TestSpec{{}, "stat", {
		R"(stat\(path="[^"]+", stat=\{ino=[0-9]+, dev=0x[0-9a-f]+:0x[0-9a-f]+, mode=S_IFREG\|0o[0-7]+, nlink=[0-9]+, uid=0, gid=0, size=[0-9]+, blksize=[0-9]+, blocks=[0-9]+, atim=\{[0-9]+s, [0-9]+ns\}, mtim=\{[0-9]+s, [0-9]+ns\}, ctim=\{[0-9]+s, [0-9]+ns\}\}\) = [0-9]+)"
	}}
#	endif
#endif // else I386
};

class TracerSyscallTest : public cosmos::TestBase {
public:

	explicit TracerSyscallTest(const std::vector<TestSpec> &specs) :
			m_specs{std::move(specs)} {
	}

protected:

	void runTests() {
		/* this context on error always makes sense so enable it unconditionally */
		//if (cosmos::proc::get_env_var("CLUES_TEST_PRINT_LINES") != std::nullopt) {
			m_print_lines = true;
		//}

		if (m_argv.size() > 1) {
			m_limit_arg = m_argv[1];
		}

		{
			const auto exe = std::string{m_argv[0]};
			auto test_dir = exe.substr(0, exe.find_last_of("/"));
			m_samples_dir = test_dir + "/samples/";
		}

		for (const auto &spec: m_specs) {
			runSpec(spec);
		}

		// explicitly shut down to prevent a bogus file descriptor
		// leak alarm in TestBase
		m_invoker.shutdown();
	}

	std::string searchReplaceRegEx(std::string regex) {
		/* replace symbolic formatting specifiers by regular
		 * expression syntax */
		for (const auto& [search, replace]: REGEX_SEARCH_REPLACE) {
			for (auto pos = regex.find(search);
					pos != regex.npos;
					pos = regex.find(search, pos)) {
				regex.erase(pos, search.size());
				regex.insert(pos, replace);
			}
		}

		return regex;
	}

	void runSpec(const TestSpec &spec) {
		std::string label = std::string{spec.label};
		if (label.empty()) {
			label = spec.filter + "()";
		}

		if (!m_limit_arg.empty() && label.find(m_limit_arg) != 0) {
			// skip non-matching test case
			return;
		}

		START_TEST(std::string{label});
		const auto exe = findSample(spec.sample_cmdline.empty() ? spec.filter : spec.sample_cmdline[0]);
		std::vector<std::string> args;
		if (!spec.filter.empty()) {
			args.push_back("-e");
			args.push_back(spec.filter);
		}
		args.push_back("--");
		args.push_back(exe);
		for (auto it = spec.sample_cmdline.begin() + 1; it < spec.sample_cmdline.end(); it++) {
			args.push_back(*it);
		}

		std::vector<bool> matches;
		matches.resize(spec.exprs.size());
		std::vector<std::regex> regexps;
		for (const auto &expr: spec.exprs) {
			try {
				const auto replaced_expr = searchReplaceRegEx(expr);
				regexps.push_back(std::regex{replaced_expr});
			} catch (std::exception &ex) {
				std::cerr << std::format("Failed to compute regular expression '{}': {}", expr, ex.what()) << "\n";
				RUN_STEP("build regex", false);
			}
		}
		size_t num_found = 0;

		auto parser = [&matches, &regexps, &num_found, this](const std::string &line) {
			if (num_found == regexps.size())
				return;

			if (m_print_lines) {
				m_lines.push_back(line);
			}

			for (size_t i = 0; i < regexps.size(); i++) {
				if (matches[i])
					continue;

				if (std::regex_search(line, regexps[i])) {
					matches[i] = true;
					num_found++;
					return;
				}
			}
		};

		std::cout << "running 'clues ";
		for (const auto &arg: args) {
			std::cout << arg << " ";
		}
		std::cout << "'\n";
		m_lines.clear();
		m_invoker.run(args, parser);

		for (size_t i = 0; i < matches.size(); i++) {
			if (!matches[i]) {
				for (const auto &line: m_lines) {
					std::cerr << "> " << line << "\n";
				}
			}
			RUN_STEP(cosmos::sprintf("regexp '%s' found", spec.exprs[i].c_str()), matches[i] == true);
		}
	}

	std::string findSample(const std::string_view sample) {
		auto path = m_samples_dir + std::string{sample};

		if (!cosmos::fs::exists_file(path)) {
			throw cosmos::RuntimeError{cosmos::sprintf("Could not find sample program at %s", path.c_str())};
		}

		return path;
	}

	std::string m_samples_dir;
	TracerInvoker m_invoker;
	const std::vector<TestSpec> m_specs;
	std::vector<std::string> m_lines;
	bool m_print_lines = false;
	// only run test cases matching this label
	std::string m_limit_arg;
};

} // end anon ns

int main(const int argc, const char **argv) {
	TracerSyscallTest test{TEST_SPECS};
	return test.run(argc, argv);
}
