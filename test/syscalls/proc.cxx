// test
#include "../utils/syscalls.hxx"

namespace {

/*
* fork() is not available on all ABIs and libc's
* fork() can create additional syscall noise, so
* directly use clone3() for this purpose.
*/
pid_t plain_fork() {
	struct clone_args cl;
	cosmos::zero_object(cl);
	cl.exit_signal = SIGCHLD;
	return syscall(SYS_clone3, &cl, sizeof(cl));
}

void pidfd_call_for_child(std::function<void (int)> cb) {
	if (const auto child = plain_fork(); child == 0) {
		// block for the parent to fetch an FD
		cosmos::signal::pause();
		return;
	} else {
		int fd = syscall(SYS_pidfd_open, child, 0);
		if (fd > 0) {
			/* perform operation on child */
			cb(fd);
			cosmos::signal::send(cosmos::ProcessID{child}, cosmos::signal::KILL);
			::wait(NULL);
		}
	}
}

const auto TESTS = std::array{
	TestSpec{SystemCallNr::CLONE, Invokers{
			[]() {
				pid_t child_tid = 9000;

				long flags = CLONE_PARENT_SETTID|SIGCHLD;
				if (sizeof(long) == 8) {
					/*
					 * this flag requires 64-bit registers, if we
					 * pass it, then `syscall()` will split it up
					 * to two registers, breaking our test.
					 */
					flags |= CLONE_CLEAR_SIGHAND;
				}
#if defined(COSMOS_X86) or defined(COSMOS_AARCH64)
				// the first three parameters are all the same on these architectures
				auto res = syscall(SYS_clone, flags, nullptr, &child_tid);
#else
#	error "adapt unit test to your ABI"
#endif
				if (res == 0) {
					_exit(123);
				} else {
					wait(NULL);
				}
			},
			I386_CROSS_ABI(([](){
				auto child_tid = alloc_struct32<pid_t>();
				*child_tid = 9000;

				long flags = CLONE_PARENT_SETTID|SIGCHLD;
				auto res = syscall32(SyscallNr32::CLONE, flags, nullptr, child_tid);
				if (res == 0) {
					_exit(123);
				} else {
					wait(NULL);
				}
			}))
		}, ENTRY_VERIFY_CB(CloneSystemCall, {
			using enum cosmos::CloneFlag;
			if (sc.abi() != clues::ABI::I386 && sizeof(long) == 8) {
				VERIFY(sc.flags.flags() == cosmos::CloneFlags{CLEAR_SIGHAND, PARENT_SETTID});
			} else {
				/* on 32-bit ABIs the CLEAR_SIGHAND bit cannot
				 * be passed in the 32-bit register */
				VERIFY(sc.flags.flags() == cosmos::CloneFlags{PARENT_SETTID});
			}
			VERIFY(*(sc.flags.exitSignal()) == cosmos::SignalNr::CHILD);
			VERIFY(sc.stack.ptr() == ForeignPtr::NO_POINTER);
			const auto& parent_tid = *sc.parent_tid;
			/* when tracing cross-ABI then there are no stack
			 * addresses used in the invoker code */
			VERIFY(((uintptr_t)parent_tid.pointer() & STACK_ADDR) == STACK_ADDR ||
					!clues::is_default_abi(sc.abi()));
		}), EXIT_VERIFY_CB(CloneSystemCall, {
			VERIFY(!sc.hasErrorCode());
			const auto& parent_tid = *sc.parent_tid;
			VERIFY(sc.new_pid.pid() == parent_tid.value());
		})
	},
	TestSpec{SystemCallNr::CLONE3, Invokers{
			[]() {
				int pidfd;
				int child_tid;
				struct clone_args args;
				memset(&args, 0, sizeof(args));
				args.flags = CLONE_CLEAR_SIGHAND|CLONE_PIDFD|CLONE_PARENT_SETTID;
				args.exit_signal = SIGCHLD;
				args.pidfd = (uintptr_t)&pidfd;
				args.parent_tid = (uintptr_t)&child_tid;
				if (syscall(SYS_clone3, &args, sizeof(args)) == 0) {
					_exit(123);
				} else {
					wait(NULL);
				}
			},
			I386_CROSS_ABI(([]() {
				auto pidfd = alloc_struct32<int>();
				auto child_tid = alloc_struct32<int>();
				auto args = alloc_struct32<struct clone_args>();
				memset(args, 0, sizeof(*args));
				args->flags = CLONE_CLEAR_SIGHAND|CLONE_PIDFD|CLONE_PARENT_SETTID;
				args->exit_signal = SIGCHLD;
				args->pidfd = (uintptr_t)pidfd;
				args->parent_tid = (uintptr_t)child_tid;
				if (syscall32(SyscallNr32::CLONE3, args, sizeof(*args)) == 0) {
					_exit(123);
				} else {
					wait(NULL);
				}
			}))
		}, ENTRY_VERIFY_CB(Clone3SystemCall, {
			using enum cosmos::CloneFlag;
			VERIFY(sc.size.value() == sizeof(clone_args));
			const auto &args = *sc.cl_args.args();
			VERIFY(args.flags() == cosmos::CloneFlags{CLEAR_SIGHAND, PIDFD, PARENT_SETTID});
			VERIFY(args.exitSignal().raw() == cosmos::SignalNr::CHILD);
			VERIFY(args.stack() == nullptr);
			VERIFY(args.stackSize() == 0);
		}), EXIT_VERIFY_CB(Clone3SystemCall, {
			VERIFY(!sc.hasErrorCode());
			VERIFY(sc.cl_args.pidfd() == FIRST_FD);
			VERIFY(sc.pid.pid() == static_cast<cosmos::ProcessID>(sc.cl_args.tid()));
		}),
	},
	TestSpec{SystemCallNr::EXECVE, Invokers{
			[]() {
				const char* const args[] = {exiter.c_str(), "5", NULL};
				const char* const env[] = {"THIS=THAT", "ME=YOU", NULL};
				::execve(exiter.c_str(), const_cast<char *const*>(args), const_cast<char*const*>(env));
				_exit(128);
			},
			I386_CROSS_ABI(([]() {
				/*
				 * setting up pointers to pointers is
				 * especially awkward when having to limit
				 * everything to a 32-bit address space.
				 */
				constexpr auto PTR_SIZE32 = sizeof(uint32_t);
				auto args = alloc32<uint32_t* const>(PTR_SIZE32*3);
				auto env = alloc32<uint32_t* const>(PTR_SIZE32*3);
				auto exiter32 = alloc_str32(exiter.c_str());
				args[0] = (uintptr_t)exiter32;
				args[1] = (uintptr_t)alloc_str32("5");
				args[2] = 0;
				env[0] = (uintptr_t)alloc_str32("THIS=THAT");
				env[1] = (uintptr_t)alloc_str32("ME=YOU");
				env[2] = 0;
				syscall32(SyscallNr32::EXECVE, exiter32, args, env);
				_exit(128);
			}))
		}, ENTRY_VERIFY_CB(ExecveSystemCall, {
			VERIFY(sc.pathname.data() == exiter);
			VERIFY(sc.argv.data() == cosmos::StringVector{exiter, "5"});
			VERIFY(sc.envp.data() == cosmos::StringVector{"THIS=THAT", "ME=YOU"});
		}), EXIT_VERIFY_CB(ExecveSystemCall, {
			VERIFY(sc.hasResultValue());
		})
	},
	TestSpec{SystemCallNr::EXECVEAT, Invokers{
			[]() {
				int fd = open(exiter.c_str(), O_RDONLY|O_PATH);
				const char* const args[] = {exiter.c_str(), "5", NULL};
				const char* const env[] = {"THIS=THAT", "ME=YOU", NULL};
				execveat(fd, "",
						const_cast<char * const *>(args),
						const_cast<char * const *>(env),
						AT_EMPTY_PATH);
				_exit(128);
			},
			I386_CROSS_ABI(([](){
				int fd = open(exiter.c_str(), O_RDONLY|O_PATH);
				/*
				 * setting up pointers to pointers is
				 * especially awkward when having to limit
				 * everything to a 32-bit address space.
				 */
				constexpr auto PTR_SIZE32 = sizeof(uint32_t);
				auto args = alloc32<uint32_t* const>(PTR_SIZE32*3);
				auto env = alloc32<uint32_t* const>(PTR_SIZE32*3);
				auto exiter32 = alloc_str32(exiter.c_str());
				auto empty = alloc_str32("");
				args[0] = (uintptr_t)exiter32;
				args[1] = (uintptr_t)alloc_str32("5");
				args[2] = 0;
				env[0] = (uintptr_t)alloc_str32("THIS=THAT");
				env[1] = (uintptr_t)alloc_str32("ME=YOU");
				env[2] = 0;
				syscall32(SyscallNr32::EXECVEAT, fd, empty, args, env, AT_EMPTY_PATH);
				_exit(128);
			}))
		}, ENTRY_VERIFY_CB(ExecveAtSystemCall, {
			VERIFY(sc.dirfd.fd() == FIRST_FD);
			VERIFY(sc.pathname.data() == "");
			VERIFY(sc.argv.data() == cosmos::StringVector{exiter, "5"});
			VERIFY(sc.envp.data() == cosmos::StringVector{"THIS=THAT", "ME=YOU"});
			using AtFlags = clues::item::AtFlagsValue::AtFlags;
			using enum clues::item::AtFlagsValue::AtFlag;
			VERIFY(sc.flags.flags() == AtFlags{EMPTY_PATH});
		}), EXIT_VERIFY_CB(ExecveAtSystemCall, {
			VERIFY(sc.hasResultValue());
		})
	},
	TestSpec{SystemCallNr::EXIT_GROUP, Invokers{
			[]() {
				syscall(SYS_exit_group, 99);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::EXIT_GROUP, 99);
			}))
		}, ENTRY_VERIFY_CB(ExitGroupSystemCall, {
			VERIFY(sc.status.status() == cosmos::ExitStatus{99});
		}), EXIT_VERIFY_CB(ExitGroupSystemCall, {
			/* there will be no syscall return event for exit
			 * system calls */
			(void)sc;
		})
	},
#ifdef CLUES_HAVE_FORK
	TestSpec{SystemCallNr::FORK, Invokers{
			[]() {
				/* the fork() wrapper may invoke SYS_clone instead */
				if (syscall(SYS_fork) == 0) {
					_exit(0);
				} else {
					wait(NULL);
				}
			},
			I386_CROSS_ABI(([]() {
				if (syscall32(SyscallNr32::FORK) == 0) {
					_exit(0);
				} else {
					wait(NULL);
				}
			}))
		}, ENTRY_VERIFY_CB(ForkSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(ForkSystemCall, {
			VERIFY(sc.hasResultValue());
		})
	},
#endif
	TestSpec{SystemCallNr::GETUID, Invokers{
			[]() {
				syscall(SYS_getuid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETUID);
			}))
		}, ENTRY_VERIFY_CB(GetUIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetUIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_real_user_id());
		})
	},
	TestSpec{SystemCallNr::GETUID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_getuid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETUID32);
			}))
		}, ENTRY_VERIFY_CB(GetUIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetUIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_real_user_id());
		})
	},
	TestSpec{SystemCallNr::GETEUID, Invokers{
			[]() {
				syscall(SYS_geteuid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEUID);
			}))
		}, ENTRY_VERIFY_CB(GetEUIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetEUIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_effective_user_id());
		})
	},
	TestSpec{SystemCallNr::GETEUID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_geteuid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEUID32);
			}))
		}, ENTRY_VERIFY_CB(GetEUIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetEUIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_effective_user_id());
		})
	},
	TestSpec{SystemCallNr::GETGID, Invokers{
			[]() {
				syscall(SYS_getgid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETGID);
			}))
		}, ENTRY_VERIFY_CB(GetGIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetGIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_real_group_id());
		})
	},
	TestSpec{SystemCallNr::GETGID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_getgid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETGID32);
			}))
		}, ENTRY_VERIFY_CB(GetGIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetGIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_real_group_id());
		})
	},
	TestSpec{SystemCallNr::GETEGID, Invokers{
			[]() {
				syscall(SYS_getegid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEGID);
			}))
		}, ENTRY_VERIFY_CB(GetEGIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetEGIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_effective_group_id());
		})
	},
	TestSpec{SystemCallNr::GETEGID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_getegid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEGID32);
			}))
		}, ENTRY_VERIFY_CB(GetEGIDSystemCall, {
			/* no input parameters */
			(void)sc;
		}), EXIT_VERIFY_CB(GetEGIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_effective_group_id());
		})
	},
	TestSpec{SystemCallNr::GETPID, Invokers{
			[]() {
				getpid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETPID);
			}))
		}, ENTRY_VERIFY_CB(GetPIDSystemCall, {
			(void)sc;
		}), EXIT_VERIFY_CB(GetPIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.pid() == tracee.pid());
		})
	},
	TestSpec{SystemCallNr::GETPPID, Invokers{
			[]() {
				getppid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETPPID);
			}))
		}, ENTRY_VERIFY_CB(GetPPIDSystemCall, {
			(void)sc;
		}), EXIT_VERIFY_CB(GetPPIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.pid() == cosmos::proc::get_own_pid());
		})
	},
	TestSpec{SystemCallNr::GETPGID, Invokers{
			InvokerConfig{[]() {
				getpgid(getpid());
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				const auto pid = getpid();
				syscall32(SyscallNr32::GETPGID, pid);
			}), IgnoreCalls{1})
		}, ENTRY_VERIFY_CB(GetPGIDSystemCall, {
			VERIFY(sc.pid.pid() == tracee.pid());
		}), EXIT_VERIFY_CB(GetPGIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.pgid() ==
					cosmos::proc::get_process_group_of(cosmos::proc::get_own_pid()));
		})
	},
	TestSpec{SystemCallNr::GETTID, Invokers{
			[]() {
				gettid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETTID);
			}))
		}, ENTRY_VERIFY_CB(GetTIDSystemCall, {
			(void)sc;
		}), EXIT_VERIFY_CB(GetTIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(cosmos::as_pid(sc.id.tid()) == tracee.pid());
		})
	},
	TestSpec{SystemCallNr::GETSID, Invokers{
			[]() {
				getsid(getpid());
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETSID, getpid());
			}))
		}, ENTRY_VERIFY_CB(GetSIDSystemCall, {
			VERIFY(sc.pid.pid() == tracee.pid());
		}), EXIT_VERIFY_CB(GetSIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.sid() == cosmos::proc::get_session_of(cosmos::proc::get_own_pid()));
		})
	},
	TestSpec{SystemCallNr::SETSID, Invokers{
			[]() {
				setsid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::SETSID);
			}))
		}, ENTRY_VERIFY_CB(SetSIDSystemCall, {
			(void)sc;
		}), EXIT_VERIFY_CB(SetSIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_sid.sid() == cosmos::proc::get_session_of(tracee.pid()));
		})
	},
	TestSpec{SystemCallNr::WAIT4, Invokers{
			[]() {
				if (const auto pid = plain_fork(); pid == 0) {
					::_exit(10);
				} else {
					int status;
					struct rusage ru;
					::syscall(SYS_wait4, pid, &status, WCONTINUED, &ru);
				}
			},
			I386_CROSS_ABI(([]() {
				if (const auto pid = ::syscall(SYS_fork); pid == 0) {
					::_exit(10);
				} else {
					auto status = alloc_struct32<int>();
					auto ru = alloc_struct32<struct rusage>();
					syscall32(SyscallNr32::WAIT4, pid, status, WCONTINUED, ru);
				}
			}))
		}, ENTRY_VERIFY_CB(Wait4SystemCall, {
			VERIFY(cosmos::to_integral(sc.pid.pid()) > 0);
			using enum cosmos::WaitFlag;
			const auto options = sc.options.options();
			VERIFY(options[WAIT_FOR_CONTINUED]);
		}), EXIT_VERIFY_CB(Wait4SystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(cosmos::to_integral(sc.event_pid.pid()) > 0);
			VERIFY(sc.pid.pid() == sc.event_pid.pid());
			const auto status = sc.wstatus.status();
			VERIFY(status != std::nullopt);
			VERIFY(status->exited() && status->status() == cosmos::ExitStatus{10});
			VERIFY(sc.rusage.usage() != std::nullopt);
		})
	},
	TestSpec{SystemCallNr::WAITID, Invokers{
			[]() {
				if (const auto pid = plain_fork(); pid == 0) {
					::_exit(10);
				} else {
					siginfo_t sinfo;
					::waitid(P_PID, pid, &sinfo, WEXITED);
				}
			},
			I386_CROSS_ABI(([]() {
				if (const auto pid = plain_fork(); pid == 0) {
					::_exit(10);
				} else {
					auto sinfo = alloc_struct32<siginfo_t>();
					syscall32(SyscallNr32::WAITID, P_PID, pid, sinfo, WEXITED, nullptr);
				}
			}))
		}, ENTRY_VERIFY_CB(WaitIDSystemCall, {
			VERIFY(sc.idtype.type() == clues::item::WaitID::PID);
			VERIFY(!sc.id_pgid);
			VERIFY(!sc.id_pidfd);
			VERIFY(sc.id_pid.has_value());
			VERIFY(!sc.siginfo.info());
			VERIFY(sc.options.options() == cosmos::WaitFlag::WAIT_FOR_EXITED);
			VERIFY(!sc.rusage.usage());
		}), EXIT_VERIFY_CB(WaitIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.siginfo.info().has_value());
			const auto &info = *sc.siginfo.info();
			VERIFY(info.sigNr() == cosmos::signal::CHILD);
			const auto child_data = *info.childData();
			VERIFY(child_data.exited());
			VERIFY(child_data.child.uid == cosmos::proc::get_real_user_id());
			VERIFY(*child_data.status == cosmos::ExitStatus{10});
			VERIFY(child_data.user_time.has_value());
			VERIFY(child_data.system_time.has_value());
			VERIFY(!sc.rusage.usage());
		})
	},
	TestSpec{SystemCallNr::WAITPID, Invokers{
			I386_ONLY(([]() {
				if (const auto pid = plain_fork(); pid == 0) {
					::_exit(10);
				} else {
					int status;
					::syscall(SYS_waitpid, pid, &status, WCONTINUED);
				}
			}))
			I386_CROSS_ABI(([]() {
				if (const auto pid = plain_fork(); pid == 0) {
					::_exit(10);
				} else {
					auto status = alloc32<int*>(sizeof(int));;
					syscall32(SyscallNr32::WAITPID, pid, status, WCONTINUED);
				}
			}))
		}, ENTRY_VERIFY_CB(WaitPIDSystemCall, {
			VERIFY(cosmos::to_integral(sc.pid.pid()) > 0);
			VERIFY(!sc.wstatus.status());
			VERIFY(sc.options.options() == cosmos::WaitFlag::WAIT_FOR_CONTINUED);
		}), EXIT_VERIFY_CB(WaitPIDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(cosmos::to_integral(sc.event_pid.pid()) > 0);
			VERIFY(sc.wstatus.status().has_value());
			const auto status = *sc.wstatus.status();
			VERIFY(status.exited());
			VERIFY(status.status() == cosmos::ExitStatus{10});
		})
	},
	TestSpec{SystemCallNr::PIDFD_OPEN, Invokers{
			[]() {
				syscall(SYS_pidfd_open, getppid(), PIDFD_NONBLOCK);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PIDFD_OPEN, getppid(), PIDFD_NONBLOCK);
			}))
		}, ENTRY_VERIFY_CB(PIDFDOpenSystemCall, {
			VERIFY(sc.pid.pid() == cosmos::proc::get_own_pid());
			VERIFY(sc.flags.flags() == cosmos::ProcessFile::OpenFlag::NONBLOCK);
		}), EXIT_VERIFY_CB(PIDFDOpenSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	},
	TestSpec{SystemCallNr::PIDFD_GETFD, Invokers{
			[]() {
				pidfd_call_for_child([](int pidfd) {
					int child_in = syscall(SYS_pidfd_getfd, pidfd, 0, 0);
					close(child_in);
				});
			},
			I386_CROSS_ABI(([]() {
				pidfd_call_for_child([](int pidfd) {
					int child_in = syscall32(SyscallNr32::PIDFD_GETFD, pidfd, 0, 0);
					close(child_in);
				});
			}))
		}, ENTRY_VERIFY_CB(PIDFDGetFDSystemCall, {
			VERIFY(sc.pidfd.fd() == FIRST_FD);
			VERIFY(sc.targetfd.fd() == cosmos::FileNum{0});
			VERIFY(sc.flags.flags().raw() == 0);
		}), EXIT_VERIFY_CB(PIDFDGetFDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == SECOND_FD);
		})
	},
	TestSpec{SystemCallNr::PIDFD_SEND_SIGNAL, Invokers{
			[]() {
				pidfd_call_for_child([](int pidfd) {
					syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, nullptr, 0);
				});
			},
			I386_CROSS_ABI(([]() {
				pidfd_call_for_child([](int pidfd) {
					syscall32(SyscallNr32::PIDFD_SEND_SIGNAL,
							pidfd, SIGKILL, nullptr, 0);
				});
			}))
		}, ENTRY_VERIFY_CB(PIDFDSendSignalSystemCall, {
			VERIFY(sc.pidfd.fd() == FIRST_FD);
			VERIFY(sc.sig.nr() == cosmos::SignalNr::KILL);
			VERIFY(!sc.siginfo.info());
			VERIFY(sc.flags.flags().raw() == 0);
		}), EXIT_VERIFY_CB(PIDFDSendSignalSystemCall, {
			VERIFY(sc.hasResultValue());
		})
	}
};

} // end ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
