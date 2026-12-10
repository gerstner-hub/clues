// test
#include "../utils/syscalls.hxx"

#ifdef CLUES_HAVE_ARCH_PRCTL
#include <asm/prctl.h>
#endif

// clues
#include <clues/private/kernel/filter.hxx>

namespace {

using clues::item::ProcessOp;

#ifndef PR_THP_DISABLE_EXCEPT_ADVISED
/* if there's no support for this then transparently use 0 as flags */
#define PR_THP_DISABLE_EXCEPT_ADVISED 0
#else
#	define HAVE_EXCEPT_ADVISED
#endif

const std::vector<TestSpecPtr> TESTS{
#ifdef COSMOS_X86
	make_spec<clues::ArchPrctlSystemCall>(SystemCallNr::ARCH_PRCTL, Invokers{
			[]() {
				// disable SET_CPUID instruction
				syscall(SYS_arch_prctl, ARCH_SET_CPUID, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::ARCH_PRCTL, ARCH_SET_CPUID, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == clues::item::ArchOpParameter::Operation::SET_CPUID);
			VERIFY_FALSE(sc.set_addr || sc.get_addr || sc.on_off_ret);
			VERIFY(sc.on_off->value() == 0);
		}), on_exit([](Tracee &, const auto &sc) {
			/* either success or ENODEV is to be expected for this
			 * test */
			VERIFY(!sc.hasErrorCode() || *sc.error()->errorCode() == cosmos::Errno::NO_DEVICE);
		})
	),
	make_spec<clues::prctl::SetSyscallUserDispatchSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				int8_t state = SYSCALL_DISPATCH_FILTER_ALLOW;
				prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0x1234, 0xff00, &state);
				prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				auto state = alloc_struct32<int8_t>();
				*state = SYSCALL_DISPATCH_FILTER_ALLOW;
				syscall32(SyscallNr32::PRCTL, PR_SET_SYSCALL_USER_DISPATCH,
						PR_SYS_DISPATCH_ON, (uint32_t)0x1234, (uint32_t)0xff00, state);
				prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_SYSCALL_USER_DISPATCH);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.mode.mode() == clues::item::SyscallUserDispatchMode::DISPATCH_ON);
			VERIFY(sc.offset->ptr() == ForeignPtr{0x1234});
			VERIFY(sc.size->value() == 0xff00);
			VERIFY(sc.on_off_switch->ptr() != ForeignPtr::NO_POINTER);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_SYSCALL_USER_DISPATCH(DISPATCH_ON)"
	),
	make_spec<clues::prctl::SetSyscallUserDispatchSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_SYSCALL_USER_DISPATCH,
						PR_SYS_DISPATCH_OFF, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_SYSCALL_USER_DISPATCH);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.mode.mode() == clues::item::SyscallUserDispatchMode::DISPATCH_OFF);
			VERIFY(!sc.offset);
			VERIFY(!sc.size);
			VERIFY(!sc.on_off_switch);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_SYSCALL_USER_DISPATCH(DISPATCH_OFF)"
	),
#endif
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{
				[]() {
				prctl(PR_SET_DUMPABLE, 1);
				prctl(PR_GET_DUMPABLE);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_DUMPABLE, 1);
				syscall32(SyscallNr32::PRCTL, PR_GET_DUMPABLE);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_DUMPABLE);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.res);
			VERIFY(sc.bool_res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.bool_res->value() == true);
		}),
		"GET_DUMPABLE"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_DUMPABLE, 1);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_DUMPABLE, 1);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_DUMPABLE);
			VERIFY(sc.bool_setting.has_value());
			VERIFY(sc.bool_setting->value() == true);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"SET_DUMPABLE"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_SET_KEEPCAPS, 1);
				prctl(PR_GET_KEEPCAPS);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_KEEPCAPS, 1);
				syscall32(SyscallNr32::PRCTL, PR_GET_KEEPCAPS);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_KEEPCAPS);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.res);
			VERIFY(sc.bool_res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.bool_res->value() == true);
		}),
		"GET_KEEPCAPS"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_KEEPCAPS, 1);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_KEEPCAPS, 1);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_KEEPCAPS);
			VERIFY(sc.bool_setting.has_value());
			VERIFY(sc.bool_setting->value() == true);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"SET_KEEPCAPS"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_CHILD_SUBREAPER, 1);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_CHILD_SUBREAPER, 1);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_CHILD_SUBREAPER);
			VERIFY(sc.bool_setting.has_value());
			VERIFY(sc.bool_setting->value() == true);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"SET_CHILD_SUBREAPER"
	),
	make_spec<clues::prctl::GetChildSubReaperSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				long reaper = 0;
				prctl(PR_SET_CHILD_SUBREAPER, 1);
				prctl(PR_GET_CHILD_SUBREAPER, &reaper);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				auto reaper = alloc_struct32<long>();
				*reaper = 0;
				prctl(PR_SET_CHILD_SUBREAPER, 1);
				syscall32(SyscallNr32::PRCTL, PR_GET_CHILD_SUBREAPER, reaper);
			}), IgnoreCalls{2})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_CHILD_SUBREAPER);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(sc.res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.is_subreaper.value() == 1);
		}),
		"GET_CHILD_SUBREAPER"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_GET_IO_FLUSHER);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_GET_IO_FLUSHER);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_IO_FLUSHER);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.res);
			VERIFY(sc.bool_res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			/* this call requires special permissions */
			(void)sc;
		}),
		"GET_IO_FLUSHER"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_IO_FLUSHER, 1);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_IO_FLUSHER, 1);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_IO_FLUSHER);
			VERIFY(sc.bool_setting.has_value());
			VERIFY(sc.bool_setting->value() == true);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			(void)sc;
			/* this call requires special permissions */
		}),
		"SET_IO_FLUSHER"
	),
	make_spec<clues::prctl::MemoryMapSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				/*
				 * this is the same pattern for most of the other
				 * operations dealing with start/end addresses of
				 * memory segments, thus we restrict ourselves to this
				 * one exemplary for the others or the same type..
				 */
				prctl(PR_SET_MM, PR_SET_MM_START_CODE, 0x1234);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_MM,
						PR_SET_MM_START_CODE, 0x1234);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_MM);
			VERIFY(sc.mm_op.operation() == clues::item::MemoryMapOp::START_CODE);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.reported_size);
			VERIFY(!sc.exe_fd);
			VERIFY(!sc.mm_struct);
			VERIFY(!sc.mm_struct_size);
			VERIFY(sc.addr.has_value());
			VERIFY(cosmos::to_integral(sc.addr->ptr()) == 0x1234);
		}), on_exit([](Tracee &, const auto &sc) {
			(void)sc;
			/* this call requires special permissions */
		}),
		"SET_MM:START_CODE"
	),
	make_spec<clues::prctl::MemoryMapSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				/*
				 * this passes a file descriptor instead of an address
				 */
				prctl(PR_SET_MM, PR_SET_MM_EXE_FILE, 3);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_MM,
						PR_SET_MM_EXE_FILE, 3);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_MM);
			VERIFY(sc.mm_op.operation() == clues::item::MemoryMapOp::EXE_FILE);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.reported_size);
			VERIFY(!sc.mm_struct);
			VERIFY(!sc.mm_struct_size);
			VERIFY(!sc.addr);
			VERIFY(sc.exe_fd->fd() == cosmos::FileNum{3});
		}), on_exit([](Tracee &, const auto &sc) {
			(void)sc;
			/* this call requires special permissions */
		}),
		"SET_MM:EXE_FILE"
	),
	make_spec<clues::prctl::MemoryMapSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				/*
				 * this receives the expected struct size to an out
				 * pointer.
				 */
				unsigned int map_size = 0;
				prctl(PR_SET_MM, PR_SET_MM_MAP_SIZE, &map_size, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				auto map_size = alloc_struct32<unsigned int>();
				*map_size = 0;
				syscall32(SyscallNr32::PRCTL, PR_SET_MM,
						PR_SET_MM_MAP_SIZE, map_size, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_MM);
			VERIFY(sc.mm_op.operation() == clues::item::MemoryMapOp::MAP_SIZE);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.mm_struct);
			VERIFY(!sc.addr);
			VERIFY(!sc.exe_fd);
			VERIFY(!sc.mm_struct_size);
			VERIFY(sc.reported_size.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			if (sc.hasErrorCode() && sc.error()->errorCode() == cosmos::Errno::PERMISSION) {
				/* when the kernel is built without CHECKPOINT_RESTORE
				 * then EPERM is returned here.
				 */
				return;
			}

			VERIFY(sc.hasResultValue());
			const auto map_size = *sc.reported_size->value();
			VERIFY(map_size >= sizeof(prctl_mm_map));
		}),
		"SET_MM:MAP_SIZE"
	),
	make_spec<clues::prctl::MemoryMapSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				/* takes a struct containing all the memory mapping information */
				prctl_mm_map map;
				map.start_code = 0x1234;
				map.end_code = 0x4321;
				map.start_data = 0x2345;
				map.end_data = 0x5432;
				map.start_brk = 0x3456;
				map.brk = 0x6543;
				map.start_stack = 0x4567;
				map.arg_start = 0x5678;
				map.arg_end = 0x8765;
				map.env_start = 0x6789;
				map.env_end = 0x9876;
				map.auxv = (__u64*)0x7890;
				map.auxv_size = 0x123;
				map.exe_fd = 14;
				prctl(PR_SET_MM, PR_SET_MM_MAP, &map, sizeof(map), 0);
			},
			I386_CROSS_ABI(([]() {
				auto map = alloc_struct32<prctl_mm_map>();;
				map->start_code = 0x1234;
				map->end_code = 0x4321;
				map->start_data = 0x2345;
				map->end_data = 0x5432;
				map->start_brk = 0x3456;
				map->brk = 0x6543;
				map->start_stack = 0x4567;
				map->arg_start = 0x5678;
				map->arg_end = 0x8765;
				map->env_start = 0x6789;
				map->env_end = 0x9876;
				map->auxv = (__u64*)0x7890;
				map->auxv_size = 0x123;
				map->exe_fd = 14;
				syscall32(SyscallNr32::PRCTL, PR_SET_MM, PR_SET_MM_MAP, map, sizeof(*map), 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_MM);
			VERIFY(sc.mm_op.operation() == clues::item::MemoryMapOp::MAP);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.addr);
			VERIFY(!sc.exe_fd);
			VERIFY(!sc.reported_size);
			VERIFY(sc.mm_struct);
			VERIFY(sc.mm_struct_size);
			VERIFY(sc.mm_struct_size->value() == sizeof(prctl_mm_map));
			const auto &map = *sc.mm_struct->map();
			/* only check the start and end attributes of the
			 * struct to keep things brief */
			VERIFY(map.start_code == 0x1234);
			VERIFY(map.exe_fd == 14);
		}), on_exit([](Tracee &, const auto &sc) {
			/* this call requires elevated privileges to succeed */
			(void)sc;
		}),
		"SET_MM:MAP"
	),
	make_spec<clues::prctl::MachineCheckKillGetSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_MCE_KILL, PR_MCE_KILL_SET,
						PR_MCE_KILL_EARLY, 0, 0);
				prctl(PR_MCE_KILL_GET, 0, 0, 0, 0);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_MCE_KILL, PR_MCE_KILL_SET,
						PR_MCE_KILL_EARLY, 0, 0);
				syscall32(SyscallNr32::PRCTL,
						PR_MCE_KILL_GET, 0, 0, 0, 0);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::MCE_KILL_GET);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.res);
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.policy_res.policy() ==
					clues::item::MachineCheckPolicy::KILL_EARLY);
		}),
		"MCE_KILL_GET"
	),
	make_spec<clues::prctl::MachineCheckKillSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_MCE_KILL, PR_MCE_KILL_CLEAR, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_MCE_KILL, PR_MCE_KILL_CLEAR, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::MCE_KILL);
			VERIFY(sc.mce_kill_op.operation() ==
					clues::item::MachineCheckOp::CLEAR);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"MCE_KILL:CLEAR"
	),
	make_spec<clues::prctl::MachineCheckKillSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_MCE_KILL, PR_MCE_KILL_SET, PR_MCE_KILL_EARLY, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_MCE_KILL, PR_MCE_KILL_SET,
						PR_MCE_KILL_EARLY, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::MCE_KILL);
			VERIFY(sc.mce_kill_op.operation() ==
					clues::item::MachineCheckOp::SET);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(sc.policy->policy() ==
					clues::item::MachineCheckPolicy::KILL_EARLY);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"MCE_KILL:SET"
	),
	make_spec<clues::prctl::CapAmbientSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_CAP_AMBIENT,
						PR_CAP_AMBIENT_CLEAR_ALL,
						0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::CAP_AMBIENT);
			VERIFY(sc.ambient_op.operation() == clues::item::AmbientCapOp::CLEAR_ALL);
			VERIFY(!sc.cap);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"CAP_AMBIENT:CLEAR_ALL"
	),
	make_spec<clues::prctl::CapAmbientSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, CAP_SYS_ADMIN, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_CAP_AMBIENT,
						PR_CAP_AMBIENT_LOWER,
						CAP_SYS_ADMIN, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* CAP_AMBIENT_RAISE is mostly the same, only that
			 * we're lacking permission to do it, so let's stick
			 * to this single test case */
			VERIFY(sc.op.operation() == ProcessOp::CAP_AMBIENT);
			VERIFY(sc.ambient_op.operation() == clues::item::AmbientCapOp::LOWER);
			VERIFY(sc.cap.has_value());
			VERIFY(sc.cap->cap() == cosmos::Capability::SYS_ADMIN);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"CAP_AMBIENT:LOWER"
	),
	make_spec<clues::prctl::CapAmbientSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_ADMIN, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_CAP_AMBIENT,
						PR_CAP_AMBIENT_IS_SET,
						CAP_NET_ADMIN, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* CAP_AMBIENT_RAISE is mostly the same, only that
			 * we're lacking permission to do it, so let's stick
			 * to this single test case */
			VERIFY(sc.op.operation() == ProcessOp::CAP_AMBIENT);
			VERIFY(sc.ambient_op.operation() == clues::item::AmbientCapOp::IS_SET);
			VERIFY(sc.cap.has_value());
			VERIFY(sc.cap->cap() == cosmos::Capability::NET_ADMIN);
			VERIFY(!sc.res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.bool_res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.bool_res->value() == false);
		}),
		"CAP_AMBIENT:IS_SET"
	),
	make_spec<clues::prctl::CapBSetSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_CAPBSET_READ, CAP_NET_ADMIN);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_CAPBSET_READ,
						CAP_NET_ADMIN, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* CAP_AMBIENT_RAISE is mostly the same, only that
			 * we're lacking permission to do it, so let's stick
			 * to this single test case */
			VERIFY(sc.op.operation() == ProcessOp::CAPBSET_READ);
			VERIFY(sc.cap.cap() == cosmos::Capability::NET_ADMIN);
			VERIFY(!sc.res);
			VERIFY(!sc.bool_setting);
			VERIFY(sc.bool_res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.bool_res->value() == true);
		}),
		"CAPBSET_READ"
	),
	make_spec<clues::prctl::CapBSetSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_CAPBSET_DROP, CAP_NET_RAW);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_CAPBSET_DROP,
						CAP_NET_RAW, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			/* CAP_AMBIENT_RAISE is mostly the same, only that
			 * we're lacking permission to do it, so let's stick
			 * to this single test case */
			VERIFY(sc.op.operation() == ProcessOp::CAPBSET_DROP);
			VERIFY(sc.cap.cap() == cosmos::Capability::NET_RAW);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.bool_res);
		}), on_exit([](Tracee &, const auto &sc) {
			(void)sc;
			/* this call requires special privileges to suceed */
		}),
		"CAPBSET_DROP"
	),
	make_spec<clues::prctl::VirtualMemoryAttrSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				auto addr = mmap(NULL, 4096, PROT_READ|PROT_WRITE,
						MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
				prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr,
						4096, "testname");
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				auto name = alloc_str32("testname");
				auto addr = mmap(NULL, 4096,
						PROT_READ|PROT_WRITE,
						MAP_PRIVATE|MAP_32BIT|MAP_ANONYMOUS,
						-1, 0);
				syscall32(SyscallNr32::PRCTL,
						PR_SET_VMA,
						PR_SET_VMA_ANON_NAME,
						addr,
						4096, name);
			}), IgnoreCalls{2})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_VMA);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.bool_res);
			VERIFY(sc.attr.attr() ==
					clues::item::VirtualMemoryAttr::ANON_NAME);
			VERIFY(sc.addr.ptr() != clues::ForeignPtr::NO_POINTER);
			VERIFY(sc.size.value() == 4096);
			VERIFY(sc.name.has_value());
			VERIFY(*sc.name->data() == "testname");
		}), on_exit([](Tracee &, const auto &sc) {
			/* this call can fail with EINVAL if kernel support is
			 * lacking */
			(void)sc;
		}),
		"PR_SET_VMA"
	),
	make_spec<clues::prctl::NameSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_NAME, "testname");
			},
			I386_CROSS_ABI(([]() {
				auto name = alloc_str32("testname");
				syscall32(SyscallNr32::PRCTL,
						PR_SET_NAME,
						name);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_NAME);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.bool_res);
			VERIFY(sc.name.has_value());
			VERIFY(sc.name->data() == "testname");
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_NAME"
	),
	make_spec<clues::prctl::NameSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_SET_NAME, "testname");
				char name[16];
				prctl(PR_GET_NAME, name);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				auto name = alloc_str32("testname");
				syscall32(SyscallNr32::PRCTL,
						PR_SET_NAME,
						name);
				auto outname = alloc32<char*>(16);
				syscall32(SyscallNr32::PRCTL,
						PR_GET_NAME,
						outname);
			}), IgnoreCalls{3})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_NAME);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.bool_res);
			VERIFY(sc.name.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.name->data() == "testname");
		}),
		"PR_GET_NAME"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_SET_NO_NEW_PRIVS,
						1, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_NO_NEW_PRIVS);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(sc.bool_setting.has_value());
			VERIFY(sc.bool_setting->value() == true);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_NO_NEW_PRIVS"
	),
	make_spec<clues::prctl::ParentDeathSignalSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_SET_PDEATHSIG, SIGSEGV, 0, 0, 0);
				long sig = 0;
				prctl(PR_GET_PDEATHSIG, &sig, 0, 0, 0);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_PDEATHSIG, SIGSEGV, 0, 0, 0);
				auto sig = alloc_struct32<long>();
				syscall32(SyscallNr32::PRCTL,
						PR_GET_PDEATHSIG,
						sig, 0, 0, 0);
			}), IgnoreCalls{2})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_PDEATHSIG);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.new_signal);
			VERIFY(sc.cur_signal.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.cur_signal->value() == cosmos::SignalNr::SEGV);
		}),
		"PR_GET_PDEATHSIG"
	),
	make_spec<clues::prctl::ParentDeathSignalSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_PDEATHSIG, SIGSEGV, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_SET_PDEATHSIG,
						SIGSEGV, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_PDEATHSIG);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.cur_signal);
			VERIFY(sc.new_signal.has_value());
			VERIFY(sc.new_signal->nr() == cosmos::SignalNr::SEGV);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_PDEATHSIG"
	),
	make_spec<clues::prctl::SetPTracerSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_PTRACER, 1, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL,
						PR_SET_PTRACER,
						1, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_PTRACER);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.pid.pid() == cosmos::ProcessID{1});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_PTRACER"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_GET_SECCOMP);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_GET_SECCOMP);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_SECCOMP);
			VERIFY(!sc.res);
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.int_res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.int_res->value() == 0);
		}),
		"PR_GET_SECCOMP"
	),
	make_spec<clues::prctl::SetSecCompSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_SECCOMP);
			VERIFY(sc.res);
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.mode.mode() == clues::item::SecCompMode::STRICT);
			VERIFY(!sc.filter);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_SECCOMP(strict)"
	),
	make_spec<clues::prctl::SetSecCompSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				struct sock_fprog prog{};
				/*
				 * an invalid bpf program jumping beyond the existing code, we only
				 * want to provoke an EINVAL return here.
				 */
				struct sock_filter filter = BPF_JUMP(BPF_JMP | BPF_JA, 10, 0, 0);
				prog.len = 1;
				prog.filter = &filter;
				prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
			},
			I386_CROSS_ABI(([]() {
				auto prog = alloc_struct32<clues::sock_fprog32>();
				auto filter = alloc_struct32<struct sock_filter>();
				prog->len = 1;
				prog->filter = static_cast<uint32_t>(reinterpret_cast<intptr_t>(filter));
				*filter = BPF_JUMP(BPF_JMP | BPF_JA, 10, 0, 0);
				syscall32(SyscallNr32::PRCTL, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_SECCOMP);
			VERIFY(sc.res);
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.mode.mode() == clues::item::SecCompMode::FILTER);
			VERIFY(sc.filter.has_value());
			const auto &filter_prog = sc.filter->prog();
			const auto &filters = sc.filter->filters();

			VERIFY(filter_prog != nullptr);
			VERIFY(filter_prog->len == 1);
			VERIFY(filter_prog->filter != nullptr);
			const clues::ForeignPtr filter_prog_ptr{reinterpret_cast<uintptr_t>(
					filter_prog->filter)};
			if (!sc.is32BitEmulationABI()) {
				VERIFY(tracee_mem_ranges.isVariablePointer(filter_prog_ptr));
			} else {
				VERIFY(tracee_32bit_ranges.containedAnywhere(filter_prog_ptr));
			}
			VERIFY(filters.size() == 1);
			const auto &filter = filters[0];
			VERIFY(filter.k == 10);
		}), on_exit([](Tracee &, const auto &sc) {
			/* should fail with EINVAL */
			VERIFY(sc.hasErrorCode());
		}),
		"PR_SET_SECCOMP(filter)"
	),
	make_spec<clues::prctl::GetSecureBitsSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_SET_KEEPCAPS, 1);
				prctl(PR_GET_SECUREBITS);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_KEEPCAPS, 1);
				syscall32(SyscallNr32::PRCTL, PR_GET_SECUREBITS);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_SECUREBITS);
			VERIFY(!sc.res);
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.bits.mask()[cosmos::SecureBit::KEEP_CAPS] == true);
			VERIFY(sc.bits.mask().count() == 1);
		}),
		"PR_GET_SECUREBITS"
	),
	make_spec<clues::prctl::SetSecureBitsSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_SECUREBITS, SECBIT_NOROOT|SECBIT_NOROOT_LOCKED);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_SECUREBITS,
						SECBIT_NOROOT|SECBIT_NOROOT_LOCKED);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_SECUREBITS);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.bits.mask() == cosmos::SecureBits{
					{cosmos::SecureBit::NOROOT,
					cosmos::SecureBit::NOROOT_LOCKED}});
		}), on_exit([](Tracee &, const auto &sc) {
			/* this should fail due to lacking privs */
			VERIFY(sc.hasErrorCode());
		}),
		"PR_SET_SECUREBITS"
	),
	make_spec<clues::prctl::SetSpeculationControlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_INDIRECT_BRANCH, PR_SPEC_FORCE_DISABLE, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_SPECULATION_CTRL,
						PR_SPEC_INDIRECT_BRANCH, PR_SPEC_FORCE_DISABLE, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_SPECULATION_CTRL);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.misfeature.misfeature() == clues::item::SpeculationCtrlMisfeature::INDIRECT_BRANCH);
			VERIFY(sc.setting.settings() == clues::item::SpeculationCtrlSetting::FORCE_DISABLE);
		}), on_exit([](Tracee &, const auto &sc) {
			/*
			 * on some environments this fails due to lacking
			 * kernel support or smth.
			 *
			 * store this information for the GET test below
			 */
			test_ctx_flags["set-speculation-ctrl-worked"] = sc.hasResultValue();

		}),
		"PR_SET_SPECULATION_CTRL"
	),
	make_spec<clues::prctl::GetSpeculationControlSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, PR_SPEC_FORCE_DISABLE, 0, 0);
				prctl(PR_GET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, 0, 0, 0);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, PR_SPEC_FORCE_DISABLE, 0, 0);
				syscall32(SyscallNr32::PRCTL, PR_GET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, 0, 0, 0);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_SPECULATION_CTRL);
			VERIFY(!sc.res);
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.misfeature.misfeature() == clues::item::SpeculationCtrlMisfeature::STORE_BYPASS);
		}), on_exit([](Tracee &, const auto &sc) {
			if (sc.hasResultValue() && test_ctx_flags["set-speculation-ctrl-worked"]) {
				using clues::item::SpeculationCtrlSetting;
				VERIFY(sc.setting.settings() == SpeculationCtrlSetting::Settings{SpeculationCtrlSetting::FORCE_DISABLE, SpeculationCtrlSetting::PRCTL});
			}
		}),
		"PR_GET_SPECULATION_CTRL"
	),
	make_spec<clues::prctl::SetTaggedAddrControlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE, 0, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_TAGGED_ADDR_CTRL,
						PR_TAGGED_ADDR_ENABLE, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_TAGGED_ADDR_CTRL);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.mode.mode() == clues::item::TaggedAddressControl::TAGGED_ADDR_ENABLE);
		}), on_exit([](Tracee &, const auto &sc) {
			test_ctx_flags["set-user-dispatch-worked"] = sc.hasResultValue();
			if (sc.hasErrorCode()) {
				/* when the kernel has no support for this
				 * then it should return EINVAL */
				VERIFY(sc.error()->errorCode() == cosmos::Errno::INVALID_ARG);
			}
		}),
		"PR_SET_TAGGED_ADDR_CTRL"
	),
	make_spec<clues::prctl::GetTaggedAddrControlSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE, 0, 0, 0, 0);
				prctl(PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE, 0, 0, 0, 0);
				syscall32(SyscallNr32::PRCTL, PR_GET_TAGGED_ADDR_CTRL,
						0, 0, 0, 0);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_TAGGED_ADDR_CTRL);
			VERIFY(!sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			if (test_ctx_flags["set-user-dispatch-worked"]) {
				VERIFY(sc.hasResultValue());
				VERIFY(sc.mode.mode() ==
						clues::item::TaggedAddressControl::TAGGED_ADDR_ENABLE);
			}
		}),
		"PR_GET_TAGGED_ADDR_CTRL"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_TASK_PERF_EVENTS_ENABLE);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_TASK_PERF_EVENTS_ENABLE);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::TASK_PERF_EVENTS_ENABLE);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_TASK_PERF_EVENTS_ENABLE"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_TASK_PERF_EVENTS_DISABLE);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_TASK_PERF_EVENTS_DISABLE);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::TASK_PERF_EVENTS_DISABLE);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_TASK_PERF_EVENTS_DISABLE"
	),
	make_spec<clues::prctl::GetTHPDisableSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{[]() {
				prctl(PR_SET_THP_DISABLE, 1, PR_THP_DISABLE_EXCEPT_ADVISED, 0, 0);
				prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_THP_DISABLE, 1, PR_THP_DISABLE_EXCEPT_ADVISED, 0, 0);
				syscall32(SyscallNr32::PRCTL, PR_GET_THP_DISABLE, 0, 0, 0, 0);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_THP_DISABLE);
			VERIFY(!sc.res);
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
#ifdef HAVE_EXCEPT_ADVISED
			VERIFY(sc.config.config() == clues::item::THPDisableState::DISABLED_EXCEPT_ADVISED);
#else
			VERIFY(sc.config.config() == clues::item::THPDisableState::DISABLED);
#endif
		}),
		"PR_GET_THP_DISABLE"
	),
	make_spec<clues::prctl::SetTHPDisableSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_THP_DISABLE, 10, PR_THP_DISABLE_EXCEPT_ADVISED, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_THP_DISABLE, 1, PR_THP_DISABLE_EXCEPT_ADVISED, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_THP_DISABLE);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.thp_disable.value() == true);
			VERIFY(sc.flags.has_value());
#ifdef HAVE_EXCEPT_ADVISED
			VERIFY(sc.flags->flags() == clues::item::THPDisableFlags::THP_DISABLE_EXCEPT_ADVICED);
#else
			VERIFY(sc.flags->flags().none());
#endif
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_GET_THP_DISABLE(thp_disable=true)"
	),
	make_spec<clues::prctl::SetTHPDisableSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_THP_DISABLE, 0, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_THP_DISABLE, 0, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_THP_DISABLE);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.thp_disable.value() == false);
			VERIFY(!sc.flags);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_GET_THP_DISABLE(thp_disable=false)"
	),
	make_spec<clues::prctl::GetTIDAddressSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				/* this prctl does not have a compat emulation call
				 * for 32-bit on x86_64, thus the kernel will always
				 * write out 8 bytes here in emulation context. this
				 * can cause stack corruption if we use an actual
				 * pointer variable here. Cast this pointer to int64_t
				 * to (int*) instead to cover all situations */
				int64_t addr;
				prctl(PR_GET_TID_ADDRESS, (int*)&addr, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				auto ptr = alloc_struct32<int**>();
				syscall32(SyscallNr32::PRCTL, PR_GET_TID_ADDRESS, ptr, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_TID_ADDRESS);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(!sc.addr.value());
		}), on_exit([](Tracee &, const auto &sc) {
			if (sc.hasErrorCode()) {
				/* when the kernel lacks
				 * CONFIG_CHECKPOINT_RESTORE it returns EINVAL
				 * here */
				VERIFY(sc.error()->errorCode() == cosmos::Errno::INVALID_ARG);
			} else {
				VERIFY(sc.hasResultValue());
				VERIFY(sc.addr.value() != ForeignPtr::NO_POINTER);
			}
		}),
		"PR_GET_TID_ADDRESS"
	),
	make_spec<clues::prctl::SetTimerSlackSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_TIMERSLACK, 500, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_TIMERSLACK, 500, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_TIMERSLACK);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(!sc.int_res);
			VERIFY(sc.slack.value() == 500);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_TIMERSLACK"
	),
	make_spec<clues::PrCtlSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{
				[]() {
				prctl(PR_SET_TIMERSLACK, 500, 0, 0, 0);
				prctl(PR_GET_TIMERSLACK);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_TIMERSLACK, 500, 0, 0, 0);
				syscall32(SyscallNr32::PRCTL, PR_GET_TIMERSLACK);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_TIMERSLACK);
			VERIFY(!sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting.has_value());
			VERIFY(sc.int_res.has_value());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.int_res->value() == 500);
		}),
		"PR_GET_TIMERSLACK"
	),
	make_spec<clues::prctl::SetTimingModeSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_TIMING, PR_TIMING_STATISTICAL);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_TIMING, PR_TIMING_STATISTICAL);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_TIMING);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.int_res);
			VERIFY(sc.mode.mode() == clues::item::TimingMode::STATISTICAL);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_TIMING"
	),
	make_spec<clues::prctl::GetTimingModeSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_GET_TIMING);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_GET_TIMING);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_TIMING);
			VERIFY(!sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.mode.mode() == clues::item::TimingMode::STATISTICAL);
		}),
		"PR_GET_TIMING"
	),
	make_spec<clues::prctl::GetTSCAccessSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				int setting;
				prctl(PR_GET_TSC, &setting);
			},
			I386_CROSS_ABI(([]() {
				auto setting = alloc_struct32<int>();
				syscall32(SyscallNr32::PRCTL, PR_GET_TSC, setting);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_TSC);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.access.access() == clues::item::TSCAccessPtr::ENABLE);
		}),
		"PR_GET_TSC"
	),
	make_spec<clues::prctl::SetTSCAccessSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_TSC, PR_TSC_ENABLE);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_TSC, PR_TSC_ENABLE);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_TSC);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.int_res);
			VERIFY(sc.access.access() == clues::item::TSCAccess::ENABLE);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_TSC"
	),
	make_spec<clues::prctl::GetMemDenyWriteExecSystemCall>(SystemCallNr::PRCTL, Invokers{
			InvokerConfig{
				[]() {
					prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN|PR_MDWE_NO_INHERIT, 0, 0, 0);
					prctl(PR_GET_MDWE, 0, 0, 0, 0);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN|PR_MDWE_NO_INHERIT, 0, 0, 0);
				syscall32(SyscallNr32::PRCTL, PR_GET_MDWE, 0, 0, 0, 0);
			}), IgnoreCalls{1})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_MDWE);
			VERIFY(!sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.int_res);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			using enum clues::item::MemDenyWriteExecProtectionMask::Flag;
			using Mask = clues::item::MemDenyWriteExecProtectionMask::Mask;
			VERIFY(sc.mask.mask() == Mask{REFUSE_EXEC_GAIN, NO_INHERIT});
		}),
		"PR_GET_MDWE"
	),
	make_spec<clues::prctl::SetMemDenyWriteExecSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN|PR_MDWE_NO_INHERIT, 0, 0, 0);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::PRCTL, PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN|PR_MDWE_NO_INHERIT, 0, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::SET_MDWE);
			VERIFY(sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.int_res);
			using enum clues::item::MemDenyWriteExecProtectionMask::Flag;
			using Mask = clues::item::MemDenyWriteExecProtectionMask::Mask;
			VERIFY(sc.mask.mask() == Mask{REFUSE_EXEC_GAIN, NO_INHERIT});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"PR_SET_MDWE"
	),
	make_spec<clues::prctl::GetAuxVectorSystemCall>(SystemCallNr::PRCTL, Invokers{
			[]() {
				char buffer[2048];
				prctl(PR_GET_AUXV, buffer, sizeof(buffer), 0, 0);
			},
			I386_CROSS_ABI(([]() {
				auto buffer = alloc32<char*>(2048);
				syscall32(SyscallNr32::PRCTL, PR_GET_AUXV, buffer, 2048, 0, 0);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.op.operation() == ProcessOp::GET_AUXV);
			VERIFY(!sc.res.has_value());
			VERIFY(!sc.bool_res);
			VERIFY(!sc.bool_setting);
			VERIFY(!sc.int_res);
			VERIFY(sc.buffer_size.value() == 2048);
		}), on_exit([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.filled_size.value() > 100 && sc.filled_size.value() < 20000);
			/* fetch the full aux vector in case it was only
			 * partially read */
			auto &rw_sc = dynamic_cast<clues::prctl::GetAuxVectorSystemCall&>(*tracee.currentSystemCall());
			rw_sc.aux_vector.fetchRemainingData(tracee);
			auto aux_vector = sc.aux_vector.vector();
			VERIFY(aux_vector.has_value());
			const auto aux_map = aux_vector->asMap();
			VERIFY(aux_map.size() > 10 && aux_map.size() < 1000);
			const auto uid = aux_vector->lookupValue(cosmos::AuxVector::UID);
			VERIFY(uid.has_value());
			VERIFY(std::get<cosmos::UserID>(*uid) == cosmos::proc::get_real_user_id());
			std::cerr << "num aux entries: " << aux_map.size() << "\n";
		}),
		"PR_GET_AUXV"
	),
};

} // end ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
