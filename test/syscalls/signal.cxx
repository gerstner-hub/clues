// test
#include "../utils/syscalls.hxx"

// Linux
#include <fcntl.h>
#include <unistd.h>

namespace {

void setup_sigset(sigset_t &ss) {
	sigemptyset(&ss);
	sigaddset(&ss, SIGINT);
	sigaddset(&ss, SIGUSR1);
}

void verify_sigset(const cosmos::SigSet &ss, const bool usr2 = false) {
	if (
		!ss.isSet(cosmos::signal::INTERRUPT) ||
		!ss.isSet(cosmos::signal::USR1) ||
		usr2 != ss.isSet(cosmos::signal::USR2)) {
		throw VerificationError{"verify_sigset failed"};
	}
}

const std::vector<TestSpecPtr> TESTS{
	make_spec<clues::RtSigActionSystemCall>(SystemCallNr::RT_SIGACTION, Invokers{
			[]() {
				using sig_handler_t = void(*)(int);
				struct sigaction act, oldact;
				memset(&act, 0, sizeof(act));
				act.sa_handler = (sig_handler_t)0x1234;
				sigaddset(&act.sa_mask, SIGCHLD);
				act.sa_flags = SA_RESTART|SA_RESETHAND;
				TWICE(::sigaction(SIGUSR1, &act, &oldact));
			},
			I386_CROSS_ABI(([]() {
				auto act = alloc_struct32<clues::kernel_sigaction32>();
				auto oldact = alloc_struct32<clues::kernel_sigaction32>();
				memset(act, 0, sizeof(*act));
				act->handler = (uint32_t)(0x1234);
				sigset_t ss;
				sigaddset(&ss, SIGCHLD);
				memcpy(&act->mask, &ss, sizeof(act->mask));
				act->flags = SA_RESTART|SA_RESETHAND;
				syscall32(SyscallNr32::RT_SIGACTION, SIGUSR1, act, oldact, 8);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.signum.nr() == cosmos::signal::USR1.raw());
			const auto &action = *sc.action.action();
			VERIFY(action.raw()->sa_handler == (void*)0x1234);
			using enum cosmos::SigAction::Flag;
			using Flags = cosmos::SigAction::Flags;
			const auto flags = Flags{{RESTART, RESET_HANDLER}};
			/* libc adds SA_RESTORER implicitly, so be prepared
			 * for that */
			VERIFY(action.getFlags() == flags || action.getFlags() == flags + Flags{RESTORER});
			VERIFY(action.mask().isSet(cosmos::signal::CHILD));
			VERIFY(sc.old_action.action() == std::nullopt);
			VERIFY(sc.sigset_size.value() == 8);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.old_action.action().has_value());
		})
	),
	make_spec<clues::SigActionSystemCall>(SystemCallNr::SIGACTION, Invokers{
			I386_ONLY(([]() {
				clues::kernel_old_sigaction act, oldact;
				cosmos::zero_object(act);
				act.handler = 0x1234;
				act.mask |= 1 << (SIGCHLD - 1);
				act.flags = SA_RESTART|SA_RESETHAND;
				TWICE(::syscall(SYS_sigaction, SIGUSR1, &act, &oldact));
			}))
			I386_CROSS_ABI(([]() {
				auto act = alloc_struct32<clues::kernel_old_sigaction>();
				auto oldact = alloc_struct32<clues::kernel_old_sigaction>();
				memset(act, 0, sizeof(*act));
				act->handler = (uint32_t)(0x1234);
				act->mask |= 1 << (SIGCHLD - 1);
				act->flags = SA_RESTART|SA_RESETHAND;
				syscall32(SyscallNr32::SIGACTION, SIGUSR1, act, oldact);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.signum.nr() == cosmos::signal::USR1.raw());
			const auto &action = *sc.action.action();
			VERIFY(action.raw()->sa_handler == (void*)0x1234);
			using enum cosmos::SigAction::Flag;
			using Flags = cosmos::SigAction::Flags;
			const auto flags = Flags{{RESTART, RESET_HANDLER}};
			/* libc adds SA_RESTORER implicitly, so be prepared
			 * for that */
			VERIFY(action.getFlags() == flags || action.getFlags() == flags + Flags{RESTORER});
			VERIFY(action.mask().isSet(cosmos::signal::CHILD));
			VERIFY(sc.old_action.action() == std::nullopt);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.old_action.action().has_value());
		})
	),
	make_spec<clues::RtSigProcMaskSystemCall>(SystemCallNr::RT_SIGPROCMASK, Invokers{
			[]() {
				sigset_t set, old;
				sigemptyset(&set);
				sigaddset(&set, SIGUSR1);
				sigfillset(&old);
				sigprocmask(SIG_BLOCK, &set, &old);
			},
			I386_CROSS_ABI(([]() {
				auto set = alloc_struct32<sigset_t>();
				auto old = alloc_struct32<sigset_t>();
				sigemptyset(set);
				sigemptyset(old);
				sigaddset(set, SIGUSR1);
				syscall32(SyscallNr32::RT_SIGPROCMASK, SIG_BLOCK, set, old, 8);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.operation.op() == clues::item::SigSetOperation::Op::BLOCK);
			const auto new_set = *sc.new_mask.sigset();

			VERIFY(new_set.isSet(cosmos::signal::USR1));
			VERIFY(sc.old_mask.sigset() == std::nullopt);
			VERIFY(sc.sigset_size.value() == 8);
		}), on_exit([](Tracee &, const auto &sc) {
			const auto old_set = *sc.old_mask.sigset();
			VERIFY(!old_set.isSet(cosmos::signal::USR1));
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::SigProcMaskSystemCall>(SystemCallNr::SIGPROCMASK, Invokers{
			I386_ONLY(([]() {
				uint32_t set = 0, old;
				set |= 1 << (SIGUSR1 - 1);
				syscall(SYS_sigprocmask, SIG_BLOCK, &set, &old);
			}))
			I386_CROSS_ABI(([]() {
				auto set = alloc_struct32<uint32_t>();
				auto old = alloc_struct32<uint32_t>();
				*set = 0;
				*set |= 1 << (SIGUSR1 - 1);
				syscall32(SyscallNr32::SIGPROCMASK, SIG_BLOCK, set, old);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.operation.op() == clues::item::SigSetOperation::Op::BLOCK);
			const auto new_set = *sc.new_mask.sigset();

			VERIFY(new_set.isSet(cosmos::signal::USR1));
		}), on_exit([](Tracee &, const auto &sc) {
			const auto old_set = *sc.old_mask.sigset();
			VERIFY(!old_set.isSet(cosmos::signal::USR1));
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::TgKillSystemCall>(SystemCallNr::TGKILL, Invokers{
			[]() {
				::tgkill(getpid(), gettid(), 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::TGKILL, getpid(), gettid(), 0);
			}))
		}, on_entry([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.thread_group.pid() == tracee.pid());
			VERIFY(cosmos::as_pid(sc.thread_id.tid()) == tracee.pid());
			VERIFY(sc.signum.nr() == cosmos::SignalNr::NONE);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
#ifdef SYS_signalfd
	make_spec<clues::SignalFDSystemCall>(SystemCallNr::SIGNALFD, Invokers{
			[]() {
				sigset_t ss;
				setup_sigset(ss);
				int fd = syscall(SYS_signalfd, -1, &ss, 8);
				close(fd);
			},
			I386_CROSS_ABI(([]() {
				auto ss = alloc_struct32<sigset_t>();
				setup_sigset(*ss);
				syscall32(SyscallNr32::SIGNALFD, -1, ss, 8);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == cosmos::FileNum::INVALID);
			const auto mask = *sc.mask.sigset();
			verify_sigset(mask);
			VERIFY(sc.sigset_size.value() == 8);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	),
#endif
	make_spec<clues::SignalFD4SystemCall>(SystemCallNr::SIGNALFD4, Invokers{
			[]() {
				sigset_t ss;
				setup_sigset(ss);
				int fd = signalfd(-1, &ss, SFD_CLOEXEC);
				close(fd);
			},
			I386_CROSS_ABI(([]() {
				auto ss = alloc_struct32<sigset_t>();
				setup_sigset(*ss);
				syscall32(SyscallNr32::SIGNALFD4, -1, ss, 8, SFD_CLOEXEC);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == cosmos::FileNum::INVALID);
			const auto mask = *sc.mask.sigset();
			verify_sigset(mask);
			VERIFY(sc.sigset_size.value() == 8);
			VERIFY(sc.flags.flags()[cosmos::SignalFD::Flag::CLOEXEC]);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	),
	make_spec<clues::SignalFD4SystemCall>(SystemCallNr::SIGNALFD4, Invokers{
			InvokerConfig{
				[]() {
					sigset_t ss;
					setup_sigset(ss);
					int fd = signalfd(-1, &ss, SFD_CLOEXEC);
					sigaddset(&ss, SIGUSR2);
					fd = signalfd(fd, &ss, 0);
					close(fd);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				auto ss = alloc_struct32<sigset_t>();
				setup_sigset(*ss);
				int fd = signalfd(-1, ss, SFD_CLOEXEC);
				sigaddset(ss, SIGUSR2);
				fd = syscall32(SyscallNr32::SIGNALFD4, fd, ss, 8, 0);
			}), IgnoreCalls{2})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			const auto mask = *sc.mask.sigset();
			verify_sigset(mask, true);
			VERIFY(sc.sigset_size.value() == 8);
			VERIFY(sc.flags.flags().none());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		}),
		"reconfig"
	),
};

} // end ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
