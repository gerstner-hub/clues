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

const std::vector<TestSpecPtr> TESTS{
	make_spec<clues::CloneSystemCall>(SystemCallNr::CLONE, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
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
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(!sc.hasErrorCode());
			const auto& parent_tid = *sc.parent_tid;
			VERIFY(sc.new_pid.pid() == parent_tid.value());
		})
	),
	make_spec<clues::Clone3SystemCall>(SystemCallNr::CLONE3, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			using enum cosmos::CloneFlag;
			VERIFY(sc.size.value() == sizeof(clone_args));
			const auto &args = *sc.cl_args.args();
			VERIFY(args.flags() == cosmos::CloneFlags{CLEAR_SIGHAND, PIDFD, PARENT_SETTID});
			VERIFY(args.exitSignal().raw() == cosmos::SignalNr::CHILD);
			VERIFY(args.stack() == nullptr);
			VERIFY(args.stackSize() == 0);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(!sc.hasErrorCode());
			VERIFY(sc.cl_args.pidfd() == FIRST_FD);
			VERIFY(sc.pid.pid() == static_cast<cosmos::ProcessID>(sc.cl_args.tid()));
		})
	),
	make_spec<clues::ExecveSystemCall>(SystemCallNr::EXECVE, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.pathname.data() == exiter);
			VERIFY(sc.argv.data() == cosmos::StringVector{exiter, "5"});
			VERIFY(sc.envp.data() == cosmos::StringVector{"THIS=THAT", "ME=YOU"});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::ExecveAtSystemCall>(SystemCallNr::EXECVEAT, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.dirfd.fd() == FIRST_FD);
			VERIFY(sc.pathname.data() == "");
			VERIFY(sc.argv.data() == cosmos::StringVector{exiter, "5"});
			VERIFY(sc.envp.data() == cosmos::StringVector{"THIS=THAT", "ME=YOU"});
			using AtFlags = clues::item::AtFlagsValue::AtFlags;
			using enum clues::item::AtFlagsValue::AtFlag;
			VERIFY(sc.flags.flags() == AtFlags{EMPTY_PATH});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::ExitGroupSystemCall>(SystemCallNr::EXIT_GROUP, Invokers{
			[]() {
				syscall(SYS_exit_group, 99);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::EXIT_GROUP, 99);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.status.status() == cosmos::ExitStatus{99});
		}), on_exit([](Tracee &, const auto &sc) {
			/* there will be no syscall return event for exit
			 * system calls */
			(void)sc;
		})
	),
#ifdef CLUES_HAVE_FORK
	make_spec<clues::ForkSystemCall>(SystemCallNr::FORK, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
#endif
	make_spec<clues::GetUIDSystemCall>(SystemCallNr::GETUID, Invokers{
			[]() {
				syscall(SYS_getuid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETUID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_real_user_id());
		})
	),
	make_spec<clues::GetUIDSystemCall>(SystemCallNr::GETUID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_getuid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETUID32);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_real_user_id());
		})
	),
	make_spec<clues::GetEUIDSystemCall>(SystemCallNr::GETEUID, Invokers{
			[]() {
				syscall(SYS_geteuid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEUID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_effective_user_id());
		})
	),
	make_spec<clues::GetEUIDSystemCall>(SystemCallNr::GETEUID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_geteuid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEUID32);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.uid() == cosmos::proc::get_effective_user_id());
		})
	),
	make_spec<clues::GetGIDSystemCall>(SystemCallNr::GETGID, Invokers{
			[]() {
				syscall(SYS_getgid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETGID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_real_group_id());
		})
	),
	make_spec<clues::GetGIDSystemCall>(SystemCallNr::GETGID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_getgid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETGID32);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_real_group_id());
		})
	),
	make_spec<clues::GetEGIDSystemCall>(SystemCallNr::GETEGID, Invokers{
			[]() {
				syscall(SYS_getegid);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEGID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_effective_group_id());
		})
	),
	make_spec<clues::GetEGIDSystemCall>(SystemCallNr::GETEGID32, Invokers{
			I386_ONLY(([]() {
				syscall(SYS_getegid32);
			}))
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETEGID32);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* no input parameters */
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.gid() == cosmos::proc::get_effective_group_id());
		})
	),
	make_spec<clues::GetPIDSystemCall>(SystemCallNr::GETPID, Invokers{
			[]() {
				getpid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETPID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			(void)sc;
		}), on_exit([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.pid() == tracee.pid());
		})
	),
	make_spec<clues::GetPPIDSystemCall>(SystemCallNr::GETPPID, Invokers{
			[]() {
				getppid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETPPID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.pid() == cosmos::proc::get_own_pid());
		})
	),
	make_spec<clues::GetPGIDSystemCall>(SystemCallNr::GETPGID, Invokers{
			InvokerConfig{[]() {
				getpgid(getpid());
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				const auto pid = getpid();
				syscall32(SyscallNr32::GETPGID, pid);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.pid.pid() == tracee.pid());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.pgid() ==
					cosmos::proc::get_process_group_of(cosmos::proc::get_own_pid()));
		})
	),
	make_spec<clues::GetTIDSystemCall>(SystemCallNr::GETTID, Invokers{
			[]() {
				gettid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETTID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			(void)sc;
		}), on_exit([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(cosmos::as_pid(sc.id.tid()) == tracee.pid());
		})
	),
	make_spec<clues::GetSIDSystemCall>(SystemCallNr::GETSID, Invokers{
			[]() {
				getsid(getpid());
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::GETSID, getpid());
			}))
		}, on_entry([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.pid.pid() == tracee.pid());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.id.sid() == cosmos::proc::get_session_of(cosmos::proc::get_own_pid()));
		})
	),
	make_spec<clues::SetSIDSystemCall>(SystemCallNr::SETSID, Invokers{
			[]() {
				setsid();
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::SETSID);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			(void)sc;
		}), on_exit([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_sid.sid() == cosmos::proc::get_session_of(tracee.pid()));
		})
	),
	make_spec<clues::Wait4SystemCall>(SystemCallNr::WAIT4, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(cosmos::to_integral(sc.pid.pid()) > 0);
			using enum cosmos::WaitFlag;
			const auto options = sc.options.options();
			VERIFY(options[WAIT_FOR_CONTINUED]);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(cosmos::to_integral(sc.event_pid.pid()) > 0);
			VERIFY(sc.pid.pid() == sc.event_pid.pid());
			const auto status = sc.wstatus.status();
			VERIFY(status != std::nullopt);
			VERIFY(status->exited() && status->status() == cosmos::ExitStatus{10});
			VERIFY(sc.rusage.usage() != std::nullopt);
		})
	),
	make_spec<clues::WaitIDSystemCall>(SystemCallNr::WAITID, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.idtype.type() == clues::item::WaitID::PID);
			VERIFY(!sc.id_pgid);
			VERIFY(!sc.id_pidfd);
			VERIFY(sc.id_pid.has_value());
			VERIFY(!sc.siginfo.info());
			VERIFY(sc.options.options() == cosmos::WaitFlag::WAIT_FOR_EXITED);
			VERIFY(!sc.rusage.usage());
		}), on_exit([](Tracee &, const auto &sc) {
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
	),
	make_spec<clues::WaitPIDSystemCall>(SystemCallNr::WAITPID, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(cosmos::to_integral(sc.pid.pid()) > 0);
			VERIFY(!sc.wstatus.status());
			VERIFY(sc.options.options() == cosmos::WaitFlag::WAIT_FOR_CONTINUED);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(cosmos::to_integral(sc.event_pid.pid()) > 0);
			VERIFY(sc.wstatus.status().has_value());
			const auto status = *sc.wstatus.status();
			VERIFY(status.exited());
			VERIFY(status.status() == cosmos::ExitStatus{10});
		})
	),
	make_spec<clues::PIDFDOpenSystemCall>(SystemCallNr::PIDFD_OPEN, Invokers{
			[]() {
				syscall(SYS_pidfd_open, getppid(), PIDFD_NONBLOCK);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PIDFD_OPEN, getppid(), PIDFD_NONBLOCK);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.pid.pid() == cosmos::proc::get_own_pid());
			VERIFY(sc.flags.flags() == cosmos::ProcessFile::OpenFlag::NONBLOCK);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	),
	make_spec<clues::PIDFDGetFDSystemCall>(SystemCallNr::PIDFD_GETFD, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.pidfd.fd() == FIRST_FD);
			VERIFY(sc.targetfd.fd() == cosmos::FileNum{0});
			VERIFY(sc.flags.flags().raw() == 0);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == SECOND_FD);
		})
	),
	make_spec<clues::PIDFDSendSignalSystemCall>(SystemCallNr::PIDFD_SEND_SIGNAL, Invokers{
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
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.pidfd.fd() == FIRST_FD);
			VERIFY(sc.sig.nr() == cosmos::SignalNr::KILL);
			VERIFY(!sc.siginfo.info());
			VERIFY(sc.flags.flags().raw() == 0);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
};

} // end ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
