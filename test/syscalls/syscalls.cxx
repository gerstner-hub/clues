// test
#include "../utils/syscalls.hxx"
#include "../utils/types.hxx"

// Linux
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

namespace {

using ABI = clues::ABI;

void verify_clock_nanosleep_entry(const clues::ClockNanoSleepSystemCall &sc) {
	VERIFY(sc.clockid.type() == cosmos::ClockType::MONOTONIC);
	using enum clues::item::ClockNanoSleepFlags::Flag;
	using Flags = clues::item::ClockNanoSleepFlags::Flags;
	VERIFY(sc.flags.flags() == Flags{ABSTIME});
	const auto &sleep_time = *sc.time.spec();
	VERIFY(sleep_time.tv_sec == 5);
	VERIFY(sleep_time.tv_nsec == 500);
}

void verify_clock_nanosleep_exit(const clues::ClockNanoSleepSystemCall &sc) {
	VERIFY(!sc.hasErrorCode());
	/* remain is unused when TIMER_ABSTIME is passed or
	 * no EINTR occurred. */
	VERIFY(!sc.remaining.spec());
}

void verify_futex_exit(const clues::FutexSystemCall &sc) {
	using FuxOp = clues::item::FutexOperation;
	VERIFY(sc.operation.command() == FuxOp::Command::WAIT);
	using enum FuxOp::Flag;
	using Flags = FuxOp::Flags;
	VERIFY(sc.operation.flags() == Flags{REALTIME});
	VERIFY(sc.value->value() == 1);
	VERIFY(sc.timeout.has_value() == 1);
	VERIFY(sc.timeout.has_value() == 1);
	const auto &ts = *sc.timeout->spec();
	VERIFY(ts.tv_sec == 5);
	VERIFY(ts.tv_nsec == 500);
}

const std::vector<TestSpecPtr> TESTS{
#ifdef CLUES_HAVE_ALARM
	make_spec<clues::AlarmSystemCall>(SystemCallNr::ALARM, Invokers{
			InvokerConfig{[]() {
					/* make two calls so that we get a non-zero return
					 * value */
					alarm(1234);
					alarm(4321);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::ALARM, 1234);
				syscall32(SyscallNr32::ALARM, 4321);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.seconds.value() == 4321);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.old_seconds.value() == 1234);
		})
	),
#endif
	make_spec<clues::BreakSystemCall>(SystemCallNr::BREAK, Invokers{
			[]() {
				syscall(SYS_brk, 0x4711);
			},
			I386_CROSS_ABI(([]() {
				/* on i386 BREAK is a different system call */
				syscall32(SyscallNr32::BRK, 0x4711);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.req_addr.ptr() == ForeignPtr{0x4711});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(!sc.hasErrorCode());
			VERIFY(sc.ret_addr.ptr() != ForeignPtr::NO_POINTER);
		})
	),
	make_spec<clues::ClockNanoSleepSystemCall>(SystemCallNr::CLOCK_NANOSLEEP, Invokers{
			[]() {
				canon_timespec ts;
				ts.tv_sec = 5;
				ts.tv_nsec = 500;
				/* avoid using the glibc wrapper, which does extra
				 * stuff on 32-bit */
				syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, &ts);
			},
			I386_CROSS_ABI(([]() {
				auto ts32 = alloc_struct32<clues::timespec32>();
				ts32->tv_sec = 5;
				ts32->tv_nsec = 500;
				syscall32(SyscallNr32::CLOCK_NANOSLEEP,
						CLOCK_MONOTONIC,
						TIMER_ABSTIME,
						ts32, ts32);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_clock_nanosleep_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_clock_nanosleep_exit(sc);
		})
	),
	make_spec<clues::ClockNanoSleepSystemCall>(SystemCallNr::CLOCK_NANOSLEEP_TIME64, Invokers{
			I386_ONLY(([]() {
				struct timespec ts;
				ts.tv_sec = 5;
				ts.tv_nsec = 500;
				syscall(SYS_clock_nanosleep_time64, CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, &ts);
			}))
			I386_CROSS_ABI(([]() {
				auto ts = alloc_struct32<struct timespec>();
				ts->tv_sec = 5;
				ts->tv_nsec = 500;
				syscall32(SyscallNr32::CLOCK_NANOSLEEP_TIME64,
						CLOCK_MONOTONIC, TIMER_ABSTIME, ts, ts);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_clock_nanosleep_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_clock_nanosleep_exit(sc);
		})
	),
	make_spec<clues::CloseSystemCall>(SystemCallNr::CLOSE, Invokers{
			[]() {
				close(2);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::CLOSE, 2);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == cosmos::FileNum{2});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	/* TODO cover more operations of futex() */
	make_spec<clues::FutexSystemCall>(SystemCallNr::FUTEX, Invokers{
			[]() {
				uint32_t fux = 123;
				canon_timespec ts;
				ts.tv_sec = 5;
				ts.tv_nsec = 500;
				syscall(SYS_futex, &fux, FUTEX_WAIT|FUTEX_CLOCK_REALTIME, 1, &ts);
			},
			I386_CROSS_ABI(([]() {
				auto fux = alloc_struct32<uint32_t>();
				auto ts = alloc_struct32<clues::timespec32>();
				ts->tv_sec = 5;
				ts->tv_nsec = 500;
				syscall32(SyscallNr32::FUTEX, fux, FUTEX_WAIT|FUTEX_CLOCK_REALTIME, 1, ts);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_futex_exit(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			/* contrary to what the man page says, CLOCK_REALTIME
			 * is _not_ supported (or not anymore) with
			 * FUTEX_WAIT. Thus is returns ENOSYS. */
			VERIFY(sc.hasErrorCode());
		})
	),
	make_spec<clues::FutexSystemCall>(SystemCallNr::FUTEX_TIME64, Invokers{
			I386_ONLY(([]() {
				uint32_t fux = 123;
				struct timespec ts;
				ts.tv_sec = 5;
				ts.tv_nsec = 500;
				syscall(SYS_futex_time64, &fux, FUTEX_WAIT|FUTEX_CLOCK_REALTIME, 1, &ts);
			}))
			I386_CROSS_ABI(([]() {
				auto fux = alloc_struct32<uint32_t>();
				auto ts = alloc_struct32<struct timespec>();
				ts->tv_sec = 5;
				ts->tv_nsec = 500;
				syscall32(SyscallNr32::FUTEX_TIME64, fux,
						FUTEX_WAIT|FUTEX_CLOCK_REALTIME, 1, ts);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_futex_exit(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			/* contrary to what the man page says, CLOCK_REALTIME
			 * is _not_ supported (or not anymore) with
			 * FUTEX_WAIT. Thus is returns ENOSYS. */
			VERIFY(sc.hasErrorCode());
		})
	),
	make_spec<clues::GetRlimitSystemCall>(SystemCallNr::GETRLIMIT, Invokers{
			[]() {
				struct rlimit lim;
				syscall(SYS_getrlimit, RLIMIT_CORE, &lim);
			},
			I386_CROSS_ABI(([]() {
				auto lim = alloc_struct32<clues::rlimit32>();
				syscall32(SyscallNr32::GETRLIMIT, RLIMIT_CORE, lim);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.type.type() == cosmos::LimitType::CORE);
			VERIFY(sc.limit.limit() == std::nullopt);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.limit.limit().has_value());
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::SetRlimitSystemCall>(SystemCallNr::SETRLIMIT, Invokers{
			[]() {
#ifdef COSMOS_I386
				clues::rlimit32 lim;
#else
				struct rlimit lim;
#endif
				lim.rlim_cur = 1000;
				lim.rlim_max = 10000;
				syscall(SYS_setrlimit, RLIMIT_CORE, &lim);
			},
			I386_CROSS_ABI(([]() {
				auto lim = alloc_struct32<clues::rlimit32>();
				lim->rlim_cur = 1000;
				lim->rlim_max = 10000;
				syscall32(SyscallNr32::SETRLIMIT, RLIMIT_CORE, lim);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.type.type() == cosmos::LimitType::CORE);
			VERIFY(sc.limit.limit().has_value());
			const auto limspec = *sc.limit.limit();
			VERIFY(limspec.getSoftLimit() == 1000);
			VERIFY(limspec.getHardLimit() == 10000);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::Prlimit64SystemCall>(SystemCallNr::PRLIMIT64, Invokers{
			[]() {
				struct rlimit old_lim;
				struct rlimit new_lim;
				new_lim.rlim_cur = 1000;
				new_lim.rlim_max = 10000;
				TWICE(prlimit(0, RLIMIT_CORE, &new_lim, &old_lim));
			},
			I386_CROSS_ABI(([]() {
				auto lim = alloc_struct32<struct rlimit>();
				lim->rlim_cur = 1000;
				lim->rlim_max = 10000;
				auto old_lim = alloc_struct32<struct rlimit>();
				syscall32(SyscallNr32::PRLIMIT64, 0, RLIMIT_CORE, lim, old_lim);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.pid.pid() == cosmos::ProcessID::SELF);
			VERIFY(sc.type.type() == cosmos::LimitType::CORE);
			VERIFY(sc.limit.limit().has_value());
			const auto newlim = *sc.limit.limit();
			VERIFY(newlim.getSoftLimit() == 1000);
			VERIFY(newlim.getHardLimit() == 10000);
			VERIFY(sc.old_limit.limit() == std::nullopt);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.old_limit.limit().has_value());
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::GetRobustListSystemCall>(SystemCallNr::GET_ROBUST_LIST, Invokers{
			[]() {
				char buffer[65535];
				size_t sizep = sizeof(buffer);
				syscall(SYS_get_robust_list, 0, buffer, &sizep);
			},
			I386_CROSS_ABI(([]() {
				auto buffer = alloc32<char*>(65535);
				auto sizep = alloc_struct32<size_t>();
				*sizep = 65535;
				syscall32(SyscallNr32::GET_ROBUST_LIST, 0, buffer, sizep);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.thread_id.tid() == cosmos::ThreadID::SELF);
			using TraceePtr = decltype(sc.list_head.pointer());
			VERIFY(sc.list_head.pointer() != TraceePtr::NO_POINTER);
			VERIFY(sc.size_ptr.value() == 65535);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.size_ptr.value() != 65535);
		})
	),
	make_spec<clues::SetRobustListSystemCall>(SystemCallNr::SET_ROBUST_LIST, Invokers{
			[]() {
				char ch;
				syscall(SYS_set_robust_list, &ch, 0);
			},
			I386_CROSS_ABI(([]() {
				auto ch = alloc32<char*>(8);
				syscall32(SyscallNr32::SET_ROBUST_LIST, ch, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.list_head.ptr() != ForeignPtr::NO_POINTER);
			VERIFY(sc.size.value() == 0);
		}), on_exit([](Tracee &, const auto &sc) {
			/* since we're applying a zero-size buffer here it
			 * will fail with EINVAL */
			VERIFY(sc.hasErrorCode());
		})
	),
	make_spec<clues::MmapSystemCall>(SystemCallNr::MMAP, Invokers{
			ABI64_ONLY(([]() {
				/* pass offset explicitly as ULL literal constant,
				 * otherwise I've observed garbage left over in the
				 * upper 4 bytes of the argument in the clang static
				 * build config */
				syscall(SYS_mmap, nullptr, 1234,
						PROT_READ|PROT_WRITE,
						MAP_PRIVATE|MAP_ANONYMOUS, -1, 0ULL);
			}))
		}, on_entry([](Tracee &, const clues::MmapSystemCall &sc) {
			VERIFY(sc.hint.ptr() == ForeignPtr::NO_POINTER);
			VERIFY(sc.length.value() == 1234);
			using enum cosmos::mem::AccessFlag;
			using AccessFlags = cosmos::mem::AccessFlags;
			VERIFY(sc.protection.prot() == AccessFlags{READ, WRITE});
			VERIFY(sc.flags.type() == cosmos::mem::MapType::PRIVATE);
			using enum cosmos::mem::MapFlag;
			using MapFlags = cosmos::mem::MapFlags;
			VERIFY(sc.flags.flags() == MapFlags{ANONYMOUS});
			VERIFY(sc.fd.fd() == cosmos::FileNum::INVALID);
			VERIFY(sc.offset.valueAs<off_t>() == 0);
			VERIFY(!sc.isOldMmap());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::MmapSystemCall>(SystemCallNr::MMAP, Invokers{
			I386_ONLY(([]() {
				clues::mmap_arg_struct args;
				std::memset(&args, 0, sizeof(args));
				args.len = 1234;
				args.prot = PROT_READ|PROT_WRITE;
				args.flags = MAP_PRIVATE|MAP_ANONYMOUS;
				args.fd = -1;
				syscall(SYS_mmap, &args);
			}))
			I386_CROSS_ABI(([]() {
				auto args = alloc_struct32<clues::mmap_arg_struct>();
				std::memset(args, 0, sizeof(*args));
				args->len = 1234;
				args->prot = PROT_READ|PROT_WRITE;
				args->flags = MAP_PRIVATE|MAP_ANONYMOUS;
				args->fd = -1;
				syscall32(SyscallNr32::MMAP, args);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const clues::MmapSystemCall &sc) {
			VERIFY(sc.isOldMmap());
			const auto &args = *sc.old_args;
			VERIFY(args.valid());
			VERIFY(args.addr() == clues::ForeignPtr::NO_POINTER);
			VERIFY(args.length() == 1234);
			VERIFY(args.offset() == 0);
			VERIFY(args.type() == cosmos::mem::MapType::PRIVATE);
			using enum cosmos::mem::MapFlag;
			using MapFlags = cosmos::mem::MapFlags;
			VERIFY(args.flags() == MapFlags{ANONYMOUS});
			using enum cosmos::mem::AccessFlag;
			using AccessFlags = cosmos::mem::AccessFlags;
			VERIFY(args.prot() == AccessFlags{READ, WRITE});
			VERIFY(args.fd() == cosmos::FileNum::INVALID);

			/*
			 * and now do the same more the non-legacy arguments
			 * which should be synced with the legacy data.
			 */
			VERIFY(sc.hint.ptr() == ForeignPtr::NO_POINTER);
			VERIFY(sc.length.value() == 1234);
			VERIFY(sc.protection.prot() == AccessFlags{READ, WRITE});
			VERIFY(sc.flags.type() == cosmos::mem::MapType::PRIVATE);
			VERIFY(sc.flags.flags() == MapFlags{ANONYMOUS});
			VERIFY(sc.fd.fd() == cosmos::FileNum::INVALID);
			VERIFY(sc.offset.valueAs<off_t>() == 0);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"legacy"
	),
	make_spec<clues::MmapSystemCall>(SystemCallNr::MMAP2, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_mmap2, nullptr, 1234,
						PROT_READ|PROT_WRITE,
						MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::MMAP2, nullptr,
					1234, PROT_READ|PROT_WRITE,
					MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
			}))
		}, on_entry([](Tracee &, const clues::MmapSystemCall &sc) {
			VERIFY(!sc.isOldMmap());
			VERIFY(sc.hint.ptr() == ForeignPtr::NO_POINTER);
			VERIFY(sc.length.value() == 1234);
			using enum cosmos::mem::AccessFlag;
			using AccessFlags = cosmos::mem::AccessFlags;
			VERIFY(sc.protection.prot() == AccessFlags{READ, WRITE});
			VERIFY(sc.flags.type() == cosmos::mem::MapType::PRIVATE);
			using enum cosmos::mem::MapFlag;
			using MapFlags = cosmos::mem::MapFlags;
			VERIFY(sc.flags.flags() == MapFlags{ANONYMOUS});
			VERIFY(sc.fd.fd() == cosmos::FileNum::INVALID);
			VERIFY(sc.offset.valueAs<off_t>() == 0);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::MprotectSystemCall>(SystemCallNr::MPROTECT, Invokers{
			[]() {
				auto mem = mmap(nullptr, 1024, PROT_READ, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
				mprotect(mem, 1024, PROT_READ|PROT_WRITE);
			},
			I386_CROSS_ABI(([]() {
				auto mem = syscall32(SyscallNr32::MMAP2, nullptr,
					1024, PROT_READ,
					MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
				syscall32(SyscallNr32::MPROTECT, mem, 1024, PROT_READ|PROT_WRITE);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.addr.ptr() != ForeignPtr::NO_POINTER);
			VERIFY(sc.length.value() == 1024);
			using enum cosmos::mem::AccessFlag;
			using AccessFlags = cosmos::mem::AccessFlags;
			VERIFY(sc.protection.prot() == AccessFlags{READ, WRITE});
			VERIFY(sc.protection.prot() ==  AccessFlags{READ, WRITE});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::MunmapSystemCall>(SystemCallNr::MUNMAP, Invokers{
			[]() {
				auto mem = mmap(nullptr, 1024, PROT_READ, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
				munmap(mem, 1024);
			},
			I386_CROSS_ABI(([]() {
				auto mem = syscall32(SyscallNr32::MMAP2, nullptr,
					1024, PROT_READ, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
				syscall32(SyscallNr32::MUNMAP, mem, 1024);
			}))
		},  on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.addr.ptr() != ForeignPtr::NO_POINTER);
			VERIFY(sc.length.value() == 1024);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::NanoSleepSystemCall>(SystemCallNr::NANOSLEEP, Invokers{
			[]() {
				canon_timespec ts;
				ts.tv_sec = 0;
				ts.tv_nsec = 500;
				syscall(SYS_nanosleep, &ts, &ts);
			},
			I386_CROSS_ABI(([]() {
				auto ts32 = alloc_struct32<clues::timespec32>();
				ts32->tv_sec = 0;
				ts32->tv_nsec = 500;
				syscall32(SyscallNr32::NANOSLEEP, ts32, ts32);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.req_time.asPtr() == sc.rem_time.asPtr());
			const auto &ts = *sc.req_time.spec();
			VERIFY(ts.tv_sec == 0);
			VERIFY(ts.tv_nsec == 500);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::RSeqSystemCall>(SystemCallNr::RSEQ, Invokers{
			[]() {
				constexpr size_t RS_SIZE = 64;
				struct rseq *rs = (struct rseq*)std::aligned_alloc(32, RS_SIZE);
				rs->cpu_id_start = 0;
				rs->cpu_id = -1;
				rs->rseq_cs = 0;
				rs->flags = RSEQ_CS_FLAG_NO_RESTART_ON_SIGNAL;
				rs->node_id = 0;
				rs->mm_cid = 0;
				syscall(SYS_rseq, rs, RS_SIZE, 0, 0x12345678);
			},
			I386_CROSS_ABI(([]() {
				constexpr size_t RS_SIZE = 64;
				struct rseq *rs = alloc32<struct rseq*>(RS_SIZE);
				rs->cpu_id_start = 0;
				rs->cpu_id = -1;
				rs->rseq_cs = 0;
				rs->flags = RSEQ_CS_FLAG_NO_RESTART_ON_SIGNAL;
				rs->node_id = 0;
				rs->mm_cid = 0;
				syscall32(SyscallNr32::RSEQ, rs, RS_SIZE, 0, 0x12345678);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.rseq_len.value() == 64);
			VERIFY(sc.flags.flags().raw() == 0);
			VERIFY(sc.signature.value() == 0x12345678);
		}), on_exit([](Tracee &, const auto &sc) {
			/*
			 * re-registering a struct rseq actually doesn't work
			 * without us knowing the existing registration done
			 * by glibc, thus we'll have to live with an error
			 * code here.
			 */
			VERIFY(sc.hasErrorCode());
		})
	),
	make_spec<clues::SetTIDAddressSystemCall>(SystemCallNr::SET_TID_ADDRESS, Invokers{
				[]() {
				int tptr;
				syscall(SYS_set_tid_address, &tptr);
			},
			I386_CROSS_ABI(([]() {
				auto tptr = alloc_struct32<int>();
				syscall32(SyscallNr32::SET_TID_ADDRESS, tptr);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.address.ptr() != ForeignPtr::NO_POINTER);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.caller_tid.tid() != cosmos::ThreadID::INVALID);
		})
	),
};

} // end anon ns


int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
