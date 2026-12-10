// test
#include "../utils/syscalls.hxx"

// Linux
#include <sys/utsname.h>

namespace {

/* common verify function for the three uname system calls */
void check_uname(const cosmos::Uname &uts) {
	VERIFY(uts.sysName() == "Linux");
	VERIFY(!uts.nodeName().empty());
	VERIFY(!uts.release().empty());
	VERIFY(!uts.version().empty());
	VERIFY(!uts.machine().empty());
	/* domainname can be empty */
}

const std::vector<TestSpecPtr> TESTS{
	make_spec<clues::GetRandomSystemCall>(SystemCallNr::GETRANDOM, Invokers{
			[]() {
				uint8_t buf[16];
				syscall(SYS_getrandom, buf, 16, GRND_NONBLOCK);
			},
			I386_CROSS_ABI(([]() {
				const auto *buffer = alloc32<uint8_t*>(16);
				syscall32(SyscallNr32::GETRANDOM, buffer, 16, GRND_NONBLOCK);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.count.value() == 16);
			VERIFY(sc.flags.flags() == cosmos::GetRandomFlags{cosmos::GetRandomFlag::NONBLOCK});
		}), on_exit([](Tracee &, const auto &sc) {
			/* we need to consider the situation that the kernel
			 * couldn't provide all data or any at all. */
			if (sc.hasResultValue()) {
				VERIFY(sc.obtained.value() > 0 && sc.obtained.value() <= 16);
			} else {
				VERIFY(sc.error()->errorCode() == cosmos::Errno::AGAIN);
			}
		})
	),
	make_spec<clues::UnameSystemCall>(SystemCallNr::UNAME, Invokers{
			[]() {
				struct utsname uts;
				uname(&uts);
			},
			I386_CROSS_ABI(([]() {
				auto uts = alloc_struct32<struct utsname>();
				syscall32(SyscallNr32::UNAME, uts);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			// only output parameters
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.utsname.uname());
			check_uname(*sc.utsname.uname());
		})
	),
	make_spec<clues::UnameSystemCall>(SystemCallNr::OLDUNAME, Invokers{
			I386_ONLY(([]() {
				/* use the current utsname struct, it is big enough */
				struct utsname uts;
				syscall(SYS_olduname, &uts);
			}))
			I386_CROSS_ABI(([]() {
				/* use the current utsname struct, it is big enough */
				auto uts = alloc_struct32<struct utsname>();
				syscall32(SyscallNr32::OLDUNAME, uts);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			// only output parameters
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.utsname.uname());
			check_uname(*sc.utsname.uname());
		})
	),
	make_spec<clues::UnameSystemCall>(SystemCallNr::OLDOLDUNAME, Invokers{
			I386_ONLY(([]() {
				/* use the current utsname struct, it is big enough */
				struct utsname uts;
				syscall(SYS_oldolduname, &uts);
			}))
			I386_CROSS_ABI(([]() {
				/* use the current utsname struct, it is big enough */
				auto uts = alloc_struct32<struct utsname>();
				syscall32(SyscallNr32::OLDOLDUNAME, uts);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			// only output parameters
			(void)sc;
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.utsname.uname());
			check_uname(*sc.utsname.uname());
		})
	),
};

} // end ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
