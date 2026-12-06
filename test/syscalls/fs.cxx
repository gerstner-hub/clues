// test
#include "../utils/syscalls.hxx"

#include <clues/private/kernel/statfs.hxx>

// Linux
#include <fcntl.h>
#include <unistd.h>

namespace {

/* check routines shared between multiple system calls */

/* shared entry check for faccessat1/2 */
template <typename SC>
bool check_faccessat_entry(const SC &access_sc) {
	VERIFY(access_sc.dirfd.fd() == FIRST_FD);
	VERIFY(access_sc.path.data() == "etc");

	using cosmos::fs::AccessCheck;
	using cosmos::fs::AccessChecks;
	const AccessChecks checks{AccessCheck::READ_OK, AccessCheck::EXEC_OK};
	VERIFY(access_sc.mode.checks() == checks);
	return true;
};

const auto LINKPATH = "/tmp/clues-syscall-fs-symlink";
const auto LINKTARGET = "/test/link/target";

const auto TESTS = std::array{
#ifdef CLUES_HAVE_ACCESS
	TestSpec{SystemCallNr::ACCESS, Invokers{
			[]() {
				if (access("/etc/", R_OK|X_OK) != 0) {

			}},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::ACCESS,
					alloc_str32("/etc/"), R_OK|X_OK);
			}))

		}, ENTRY_VERIFY_CB(AccessSystemCall, {
			VERIFY(sc.path.data() == "/etc/");
			using cosmos::fs::AccessCheck;
			using cosmos::fs::AccessChecks;
			const AccessChecks checks{AccessCheck::READ_OK, AccessCheck::EXEC_OK};
			VERIFY(sc.mode.checks() == checks);
		}), EXIT_VERIFY_CB(AccessSystemCall, {
			VERIFY(!sc.hasErrorCode());
		}),
	},
#endif
	TestSpec{SystemCallNr::FACCESSAT, Invokers{
			[]() {
				auto dirfd = open("/", O_RDONLY|O_DIRECTORY);
				syscall(SYS_faccessat, dirfd, "etc", R_OK|X_OK);
			},
			I386_CROSS_ABI(([]() {
				auto dirfd = open("/", O_RDONLY|O_DIRECTORY);
				syscall32(SyscallNr32::FACCESSAT, dirfd, alloc_str32("etc"), R_OK|X_OK);
			}))
		}, ENTRY_VERIFY_CB(FAccessAtSystemCall, {
			VERIFY(check_faccessat_entry(sc));
		}), EXIT_VERIFY_CB(FAccessAtSystemCall, {
			VERIFY(!sc.hasErrorCode());
		}),
	},
	TestSpec{SystemCallNr::FACCESSAT2, Invokers{
			[]() {
				auto dirfd = open("/", O_RDONLY|O_DIRECTORY);
				syscall(SYS_faccessat2, dirfd, "etc", R_OK|X_OK, AT_EACCESS);
			},
			I386_CROSS_ABI(([]() {
				auto dirfd = open("/", O_RDONLY|O_DIRECTORY);
				syscall32(SyscallNr32::FACCESSAT2, dirfd, alloc_str32("etc"), R_OK|X_OK, AT_EACCESS);
			}))
		},
		ENTRY_VERIFY_CB(FAccessAt2SystemCall, {
			VERIFY(check_faccessat_entry(sc));
			using AtFlags = clues::item::AtFlagsValue::AtFlags;
			using enum clues::item::AtFlagsValue::AtFlag;
			VERIFY(sc.flags.flags() == AtFlags{EACCESS})
		}), EXIT_VERIFY_CB(FAccessAt2SystemCall, {
			VERIFY(!sc.hasErrorCode());
		}),
	},
	/* TODO: cover more operations from fcntl */
	TestSpec{SystemCallNr::FCNTL, Invokers{
			[]() { /* F_GETFD test */
				int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
				syscall(SYS_fcntl, fd, F_GETFD);
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
				syscall32(SyscallNr32::FCNTL, fd, F_GETFD);
			}))
		},
		ENTRY_VERIFY_CB(FcntlSystemCall, {
			using Oper = clues::item::FcntlOperation::Oper;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.operation.operation() == Oper::GETFD);
		}), EXIT_VERIFY_CB(FcntlSystemCall, {
			VERIFY(sc.hasResultValue());
			using DescFlags = cosmos::FileDescriptor::DescFlags;
			using enum cosmos::FileDescriptor::DescFlag;
			VERIFY(sc.ret_fd_flags->flags() == DescFlags{CLOEXEC});
		}),
		"GETFD"
	},
	TestSpec{SystemCallNr::FCNTL, Invokers{
			[]() {
				/* F_SETFD test */
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				syscall(SYS_fcntl, fd, F_SETFD, FD_CLOEXEC);
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
				syscall32(SyscallNr32::FCNTL, fd, F_SETFD, FD_CLOEXEC);
			}))
		},
		ENTRY_VERIFY_CB(FcntlSystemCall, {
			using Oper = clues::item::FcntlOperation::Oper;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.operation.operation() == Oper::SETFD);
			using DescFlags = cosmos::FileDescriptor::DescFlags;
			using enum cosmos::FileDescriptor::DescFlag;
			VERIFY(sc.fd_flags_arg->flags() == DescFlags{CLOEXEC});
		}), EXIT_VERIFY_CB(FcntlSystemCall, {
			VERIFY(sc.hasResultValue());
		}),
		"SETFD"
	},
	TestSpec{SystemCallNr::FCNTL64, Invokers{
			I386_ONLY(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
				syscall(SYS_fcntl64, fd, F_GETFD);
			}))
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
				syscall32(SyscallNr32::FCNTL64, fd, F_GETFD);
			}))
		}, ENTRY_VERIFY_CB(FcntlSystemCall, {
			using Oper = clues::item::FcntlOperation::Oper;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.operation.operation() == Oper::GETFD);
		}), EXIT_VERIFY_CB(FcntlSystemCall, {
			using DescFlags = cosmos::FileDescriptor::DescFlags;
			using enum cosmos::FileDescriptor::DescFlag;
			VERIFY(sc.hasResultValue());
			VERIFY(sc.ret_fd_flags->flags() == DescFlags{CLOEXEC});
		}),
	},
	TestSpec{SystemCallNr::FSTAT, Invokers{
			[]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				struct stat st;
				syscall(SYS_fstat, fd, &st);
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				/* the size of this struct stat is too big,
				 * but it doesn't matter as long as we don't
				 * interpret it in this callback */
				auto st = alloc_struct32<struct stat>();
				syscall32(SyscallNr32::FSTAT, fd, st);
			}))
		}, ENTRY_VERIFY_CB(FstatSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(FstatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &sb = *sc.statbuf.status();
			VERIFY(sb.valid());
			VERIFY(sb.mode().mask().raw() == 0755);
			VERIFY(sb.type().isDirectory());
			VERIFY(sb.uid() == cosmos::UserID::ROOT);
			VERIFY(sb.gid() == cosmos::GroupID::ROOT);
		}),
	},
	TestSpec{SystemCallNr::FSTAT64, Invokers{
			I386_ONLY(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
				struct stat st;
				syscall(SYS_fstat64, fd, &st);
			}))
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				auto st = alloc_struct32<struct stat>();
				syscall32(SyscallNr32::FSTAT64, fd, st);
			}))
		}, ENTRY_VERIFY_CB(FstatSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(FstatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &sb = *sc.statbuf.status();
			VERIFY(sb.valid());
			VERIFY(sb.mode().mask().raw() == 0755);
			VERIFY(sb.type().isDirectory());
			VERIFY(sb.uid() == cosmos::UserID::ROOT);
			VERIFY(sb.gid() == cosmos::GroupID::ROOT);
		}),
	},
	TestSpec{SystemCallNr::OLDFSTAT, Invokers{
			I386_ONLY(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
				/* the struct will be too big, bug that should be no
				 * matter as long as we don't touch it here */
				struct stat st;
				TWICE(syscall(SYS_oldfstat, fd, &st));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				auto st = alloc_struct32<struct stat>();
				syscall32(SyscallNr32::OLDFSTAT, fd, st);
			}))
		}, ENTRY_VERIFY_CB(FstatSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(FstatSystemCall, {
			/* NOTE: this call could fail if some of the metadata
			 * doesn't fit in the old stat structure */
			VERIFY(sc.hasResultValue());
			const auto &sb = *sc.statbuf.status();
			VERIFY(sb.valid());
			VERIFY(sb.mode().mask().raw() == 0755);
			VERIFY(sb.type().isDirectory());
			VERIFY(sb.uid() == cosmos::UserID::ROOT);
			VERIFY(sb.gid() == cosmos::GroupID::ROOT);
		}),
	},
#ifdef CLUES_HAVE_LEGACY_GETDENTS
	TestSpec{SystemCallNr::GETDENTS, Invokers{
			[]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				char buffer[65535];
				/* do it TWICE, but we need to seek back to the
				 * beginning of the directory here, thus it needs
				 * extra code */
				syscall(SYS_getdents, fd, buffer, sizeof(buffer));
				lseek(fd, 0, SEEK_SET);
				syscall(SYS_getdents, fd, buffer, sizeof(buffer));
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				char *buffer = alloc32<char*>(65535);
				syscall32(SyscallNr32::GETDENTS, fd, buffer, 65535);
			}))
		}, ENTRY_VERIFY_CB(GetDentsSystemCall, {
			VERIFY(sc.fd.fd() == cosmos::FileNum{FIRST_FD});
			VERIFY(sc.dirent.entries().size() == 0);
			VERIFY(sc.size.value() == 65535);
		}), EXIT_VERIFY_CB(GetDentsSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto bytes = sc.ret_bytes.value();
			VERIFY(bytes > 0 && bytes < 65535);
			const auto &entries = sc.dirent.entries();
			// a least ".", ".."
			VERIFY(entries.size() > 2);
			bool found_tmp = false;
			bool found_root = false;

			using enum cosmos::DirEntry::Type;

			for (const auto &entry: entries) {
				if (entry.name == "tmp") {
					found_tmp = true;
					VERIFY(entry.type == DIRECTORY);
				} else if (entry.name == "root") {
					found_root = true;
					VERIFY(entry.type == DIRECTORY);
				}
			}

			VERIFY(found_tmp && found_root);
		})
	},
#endif
	TestSpec{SystemCallNr::GETDENTS64, Invokers{
			[]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				char buffer[65535];
				syscall(SYS_getdents64, fd, buffer, sizeof(buffer));
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				char *buffer = alloc32<char*>(65535);
				syscall32(SyscallNr32::GETDENTS64, fd, buffer, 65535);
			}))
		}, ENTRY_VERIFY_CB(GetDentsSystemCall, {
			VERIFY(sc.fd.fd() == cosmos::FileNum{FIRST_FD});
			VERIFY(sc.size.value() == 65535);
		}), EXIT_VERIFY_CB(GetDentsSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto bytes = sc.ret_bytes.valueAs<unsigned int>();
			VERIFY(bytes > 0 && bytes < 65535);
			const auto &entries = sc.dirent.entries();
			// a least ".", ".."
			VERIFY(entries.size() > 2);
			bool found_tmp = false;
			bool found_root = false;

			using enum cosmos::DirEntry::Type;

			for (const auto &entry: entries) {
				if (entry.name == "tmp") {
					found_tmp = true;
					VERIFY(entry.type == DIRECTORY);
				} else if (entry.name == "root") {
					found_root = true;
					VERIFY(entry.type == DIRECTORY);
				}
			}

			VERIFY(found_tmp && found_root);
		}),
	},
#ifdef CLUES_HAVE_LSTAT
	TestSpec{SystemCallNr::LSTAT, Invokers{
			InvokerConfig{[]() {
				struct stat st;
				TWICE(syscall(SYS_lstat, "/", &st));
			}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				/* struct will be too big, but that doesn't
				 * matter for testing */
				auto st = alloc_struct32<struct stat>();
				auto path = alloc_str32("/");
				syscall32(SyscallNr32::LSTAT, path, st);
			}))
		}, ENTRY_VERIFY_CB(LstatSystemCall, {
			VERIFY(sc.path.data() == "/");
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(LstatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &st = *sc.statbuf.status();
			VERIFY(st.uid() == cosmos::UserID::ROOT);
			VERIFY(st.gid() == cosmos::GroupID::ROOT);
			VERIFY(st.type().isDirectory());
		}),
	},
#endif
	TestSpec{SystemCallNr::LSTAT64, Invokers{
			I386_ONLY(([]() {
				struct stat st;
				TWICE(syscall(SYS_lstat64, "/", &st));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				auto st = alloc_struct32<struct stat>();
				auto path = alloc_str32("/");
				syscall32(SyscallNr32::LSTAT64, path, st);
			}))
		}, ENTRY_VERIFY_CB(LstatSystemCall, {
			VERIFY(sc.path.data() == "/");
		}), EXIT_VERIFY_CB(LstatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &st = *sc.statbuf.status();
			VERIFY(st.uid() == cosmos::UserID::ROOT);
			VERIFY(st.gid() == cosmos::GroupID::ROOT);
			VERIFY(st.type().isDirectory());
		})
	},
	TestSpec{SystemCallNr::OLDLSTAT, Invokers{
			I386_ONLY(([]() {
				/* the struct will be too big, bug that should be no
				 * matter as long as we don't touch it here */
				struct stat st;
				TWICE(syscall(SYS_oldlstat, "/", &st));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				auto st = alloc_struct32<struct stat>();
				auto path = alloc_str32("/");
				syscall32(SyscallNr32::OLDLSTAT, path, st);
			}))
		}, ENTRY_VERIFY_CB(LstatSystemCall, {
			VERIFY(sc.path.data() == "/");
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(LstatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &st = *sc.statbuf.status();
			VERIFY(st.uid() == cosmos::UserID::ROOT);
			VERIFY(st.gid() == cosmos::GroupID::ROOT);
			VERIFY(st.type().isDirectory());
		}),
	},
	TestSpec{SystemCallNr::STAT64, Invokers{
			I386_ONLY(([]() {
				struct stat st;
				TWICE(syscall(SYS_stat64, "/", &st));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				auto st = alloc_struct32<struct stat>();
				auto path = alloc_str32("/");
				syscall32(SyscallNr32::STAT64, path, st);
			}))
		}, ENTRY_VERIFY_CB(StatSystemCall, {
			VERIFY(sc.path.data() == "/");
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(StatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &st = *sc.statbuf.status();
			VERIFY(st.uid() == cosmos::UserID::ROOT);
			VERIFY(st.gid() == cosmos::GroupID::ROOT);
			VERIFY(st.type().isDirectory());
		}),
	},
#ifdef CLUES_HAVE_STAT
	TestSpec{SystemCallNr::STAT, Invokers{
			InvokerConfig{[]() {
				struct stat st;
				TWICE(syscall(SYS_stat, "/", &st));
			}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				auto st = alloc_struct32<struct stat>();
				auto path = alloc_str32("/");
				syscall32(SyscallNr32::STAT, path, st);
			}))
		}, ENTRY_VERIFY_CB(StatSystemCall, {
			VERIFY(sc.path.data() == "/");
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(StatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &st = *sc.statbuf.status();
			VERIFY(st.uid() == cosmos::UserID::ROOT);
			VERIFY(st.gid() == cosmos::GroupID::ROOT);
			VERIFY(st.type().isDirectory());
		}),
	},
#endif
	TestSpec{SystemCallNr::OLDSTAT, Invokers{
			I386_ONLY(([]() {
				struct stat st;
				TWICE(syscall(SYS_oldstat, "/", &st));
				}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				auto st = alloc_struct32<struct stat>();
				auto path = alloc_str32("/");
				syscall32(SyscallNr32::OLDSTAT, path, st);
			}))
		}, ENTRY_VERIFY_CB(StatSystemCall, {
			VERIFY(sc.path.data() == "/");
			VERIFY(sc.statbuf.status() == std::nullopt);
		}), EXIT_VERIFY_CB(StatSystemCall, {
			VERIFY(sc.hasResultValue());
			const auto &st = *sc.statbuf.status();
			VERIFY(st.uid() == cosmos::UserID::ROOT);
			VERIFY(st.gid() == cosmos::GroupID::ROOT);
			VERIFY(st.type().isDirectory());
		}),
	},
#ifdef CLUES_HAVE_OPEN
	TestSpec{SystemCallNr::OPEN, Invokers{
			[]() {
				syscall(SYS_open, "/etc/fstab", O_RDONLY|O_CLOEXEC);
			},
			I386_CROSS_ABI(([]() {
				auto path = alloc_str32("/etc/fstab");
				syscall32(SyscallNr32::OPEN, path, O_RDONLY|O_CLOEXEC);
			}))
		}, ENTRY_VERIFY_CB(OpenSystemCall, {
			VERIFY(sc.filename.data() == "/etc/fstab");
			using enum cosmos::OpenMode;
			using enum cosmos::OpenFlag;
			using OpenFlags = cosmos::OpenFlags;
			VERIFY(sc.flags.flags() == OpenFlags{CLOEXEC});
			VERIFY(sc.flags.mode() == READ_ONLY);
			VERIFY(!sc.mode.has_value());
		}), EXIT_VERIFY_CB(OpenSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	},
	TestSpec{SystemCallNr::OPEN, Invokers{
			[]() {
				syscall(SYS_open, "/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0755);
			},
			I386_CROSS_ABI(([]() {
				auto path = alloc_str32("/tmp");
				syscall32(SyscallNr32::OPEN, path, O_WRONLY|O_TMPFILE|O_CLOEXEC, 0755);
			}))
		}, ENTRY_VERIFY_CB(OpenSystemCall, {
			VERIFY(sc.filename.data() == "/tmp");
			using enum cosmos::OpenMode;
			using enum cosmos::OpenFlag;
			using OpenFlags = cosmos::OpenFlags;
			VERIFY(sc.flags.flags() == OpenFlags{CLOEXEC,TMPFILE});
			VERIFY(sc.flags.mode() == WRITE_ONLY);
			VERIFY(sc.mode.has_value());
			const auto &mode_par = *sc.mode;
			VERIFY(mode_par.mode() == cosmos::FileMode{cosmos::FileModeBit{0755}});
		}), EXIT_VERIFY_CB(OpenSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		}),
		"CREAT"
	},
#endif
	TestSpec{SystemCallNr::OPENAT, Invokers{
			InvokerConfig{[]() {
				auto fd = open("/etc", O_RDONLY|O_DIRECTORY);
				syscall(SYS_openat, fd, "fstab", O_RDONLY|O_CLOEXEC);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				auto dirpath = alloc_str32("/etc");
				auto filepath = alloc_str32("fstab");
				auto fd = open(dirpath, O_RDONLY|O_DIRECTORY);
				syscall32(SyscallNr32::OPENAT, fd, filepath, O_RDONLY|O_CLOEXEC);
			}), IgnoreCalls{3})
		}, ENTRY_VERIFY_CB(OpenAtSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD)
			VERIFY(sc.filename.data() == "fstab");
			using enum cosmos::OpenMode;
			using enum cosmos::OpenFlag;
			using OpenFlags = cosmos::OpenFlags;
			VERIFY(sc.flags.flags() == OpenFlags{CLOEXEC});
			VERIFY(sc.flags.mode() == READ_ONLY);
			VERIFY(!sc.mode.has_value());
		}), EXIT_VERIFY_CB(OpenAtSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == SECOND_FD);
		}),
	},
	TestSpec{SystemCallNr::OPENAT, Invokers{
			InvokerConfig{[]() {
				auto fd = open("/tmp", O_RDONLY|O_DIRECTORY);
				syscall(SYS_openat, fd, ".", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0755);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				auto dirpath = alloc_str32("/tmp");
				auto filepath = alloc_str32(".");
				auto fd = open(dirpath, O_RDONLY|O_DIRECTORY);
				syscall32(SyscallNr32::OPENAT, fd, filepath, O_WRONLY|O_CLOEXEC|O_TMPFILE, 0755);
			}), IgnoreCalls{3})
		}, ENTRY_VERIFY_CB(OpenAtSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD)
			VERIFY(sc.filename.data() == ".");
			using enum cosmos::OpenMode;
			using enum cosmos::OpenFlag;
			using OpenFlags = cosmos::OpenFlags;
			VERIFY(sc.flags.flags() == OpenFlags{CLOEXEC,TMPFILE});
			VERIFY(sc.flags.mode() == WRITE_ONLY);
			VERIFY(sc.mode.has_value());
			const auto &mode_par = *sc.mode;
			VERIFY(mode_par.mode() == cosmos::FileMode{cosmos::FileModeBit{0755}});
		}), EXIT_VERIFY_CB(OpenAtSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == SECOND_FD);
		}),
		"CREAT"
	},
	TestSpec{SystemCallNr::FADVISE64, Invokers{
			[]() {
				auto fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0640);
#ifdef COSMOS_X86_64
				syscall(SYS_fadvise64, fd, (1LL << 32) + 123, 4096, POSIX_FADV_NOREUSE);
#elif defined(COSMOS_I386)
				syscall(SYS_fadvise64, fd, 123, 1, 4096, POSIX_FADV_NOREUSE);
#elif defined(COSMOS_AARCH64)
				syscall(SYS_fadvise64, fd, (1LL << 32) + 123, 4096, POSIX_FADV_NOREUSE);
#else
#	error "unsupported ABI"
#endif
			},
			I386_CROSS_ABI(([]() {
				auto fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0640);
				syscall32(SyscallNr32::FADVISE64, fd, 123, 1, 4096, POSIX_FADV_NOREUSE);
			}))
		}, ENTRY_VERIFY_CB(FAdviseSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.offset() == (1LL << 32) + 123);
			VERIFY(sc.size() == 4096);
			VERIFY(sc.advice.advice() == cosmos::FileDescriptor::AccessAdvice::NOREUSE);
		}), EXIT_VERIFY_CB(FAdviseSystemCall, {
			VERIFY(sc.hasResultValue());
		}),
	},
	TestSpec{SystemCallNr::FADVISE64_64, Invokers{
			I386_ONLY(([]() {
				auto fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0640);
				syscall(SYS_fadvise64_64, fd, 128, 1, 64, 2, POSIX_FADV_RANDOM);
			}))
			I386_CROSS_ABI(([]() {
				auto fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0640);
				syscall32(SyscallNr32::FADVISE64_64, fd, 128, 1, 64, 2, POSIX_FADV_RANDOM);
			}))
		}, ENTRY_VERIFY_CB(FAdviseSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.offset() == (1LL << 32) + 128);
			VERIFY(sc.size() == (1LL << 33) + 64);
			VERIFY(sc.advice.advice() == cosmos::FileDescriptor::AccessAdvice::RANDOM);
		}), EXIT_VERIFY_CB(FAdviseSystemCall, {
			VERIFY(sc.hasResultValue());
		}),
	},
	TestSpec{SystemCallNr::UMASK, Invokers{
			InvokerConfig{[]() {
				umask(0011);
				umask(0077);
				}, IgnoreCalls{1}},
			I386_CROSS_ABI(([]() {
				umask(0011);
				syscall32(SyscallNr32::UMASK, 0077);
			}), IgnoreCalls{1})
		}, ENTRY_VERIFY_CB(UmaskSystemCall, {
			VERIFY(sc.new_mask.mode() == cosmos::FileMode{cosmos::ModeT{0077}});
		}), EXIT_VERIFY_CB(UmaskSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.old_mask.mode() == cosmos::FileMode{cosmos::ModeT{0011}});
		})
	},
#ifdef CLUES_HAVE_READLINK /* not available on aarch64 */
	TestSpec{SystemCallNr::READLINK, Invokers{
			[]() {
				if (symlink(LINKTARGET, LINKPATH) < 0) {

				}
				char buf[1024];
				if (readlink(LINKPATH, buf, sizeof(buf)) < 0) {

				}
				unlink(LINKPATH);
			},
			I386_CROSS_ABI(([]() {
				if (symlink(LINKTARGET, LINKPATH) < 0) {

				}
				auto buf = alloc32<char*>(1024);
				auto linkpath = alloc_str32(LINKPATH);
				syscall32(SyscallNr32::READLINK, linkpath, buf, 1024);
				unlink(LINKPATH);
			}))
		}, ENTRY_VERIFY_CB(ReadLinkSystemCall, {
			VERIFY(*sc.path.data() == LINKPATH);
			VERIFY(sc.bufsiz.value() == 1024);
			VERIFY(is_valid_variable_ptr(sc, sc.buf.ptr()));
		}), EXIT_VERIFY_CB(ReadLinkSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.filled_bytes.value() == strlen(LINKTARGET));
			VERIFY(*sc.buf.data() == LINKTARGET);
		}),
	},
#endif
	TestSpec{SystemCallNr::READLINKAT, Invokers{
			[]() {
				if (symlink(LINKTARGET, LINKPATH) < 0) {
				}
				int fd = open("/tmp", O_RDONLY|O_DIRECTORY);
				char buf[1024];
				if (readlinkat(fd, LINKPATH, buf, sizeof(buf)) < 0) {

				}
				unlink(LINKPATH);
				close(fd);
			},
			I386_CROSS_ABI(([]() {
				if (symlink(LINKTARGET, LINKPATH) < 0) {

				}
				int fd = open("/tmp", O_RDONLY|O_DIRECTORY);
				auto buf = alloc32<char*>(1024);
				auto linkpath = alloc_str32(LINKPATH);
				syscall32(SyscallNr32::READLINKAT, fd, linkpath, buf, 1024);
				unlink(LINKPATH);
			}))
		}, ENTRY_VERIFY_CB(ReadLinkAtSystemCall, {
			VERIFY(*sc.path.data() == LINKPATH);
			VERIFY(sc.bufsiz.value() == 1024);
			VERIFY(is_valid_variable_ptr(sc, sc.buf.ptr()));
			VERIFY(sc.dirfd.fd() == FIRST_FD);
		}), EXIT_VERIFY_CB(ReadLinkAtSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.filled_bytes.value() == strlen(LINKTARGET));
			VERIFY(*sc.buf.data() == LINKTARGET);
		}),
	},
	TestSpec{SystemCallNr::STATFS, Invokers{
			[]() {
				struct statfs st;
#ifdef COSMOS_I386
				syscall(SYS_statfs, "/proc", &st);
#else
				statfs("/proc", &st);
#endif
			},
			I386_CROSS_ABI(([]() {
				auto st = alloc_struct32<clues::statfs>();
				auto path = alloc_str32("/proc");
				syscall32(SyscallNr32::STATFS, path, st);
			}))
		}, ENTRY_VERIFY_CB(StatFSSystemCall, {
			VERIFY(sc.path.data() == "/proc");
			VERIFY(!sc.buf.status());
		}), EXIT_VERIFY_CB(StatFSSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.buf.status().has_value());
			const auto &st = *sc.buf.status();
			VERIFY(st.valid());
			VERIFY(st.fsType() == cosmos::FileSystemStatus::Magic::PROC);
			VERIFY(st.nameLen() >= 255);
		}),
	},
	TestSpec{SystemCallNr::FSTATFS, Invokers{
			[]() {
				struct statfs st;
				int fd = open("/proc", O_RDONLY|O_DIRECTORY);
#ifdef COSMOS_I386
				syscall(SYS_fstatfs, fd, &st);
#else
				fstatfs(fd, &st);
#endif
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/proc", O_RDONLY|O_DIRECTORY);
				auto st = alloc_struct32<clues::statfs>();
				syscall32(SyscallNr32::FSTATFS, fd, st);
			}))
		}, ENTRY_VERIFY_CB(FStatFSSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(!sc.buf.status());
		}), EXIT_VERIFY_CB(FStatFSSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.buf.status().has_value());
			const auto &st = *sc.buf.status();
			VERIFY(st.valid());
			VERIFY(st.fsType() == cosmos::FileSystemStatus::Magic::PROC);
			VERIFY(st.nameLen() >= 255);
		}),
	},
#ifdef COSMOS_X86
	TestSpec{SystemCallNr::FSTATFS64, Invokers{
			I386_ONLY(([]() {
				struct statfs st;
				int fd = open("/proc", O_RDONLY|O_DIRECTORY);
				fstatfs(fd, &st);
			}))
			I386_CROSS_ABI(([]() {
				int fd = open("/proc", O_RDONLY|O_DIRECTORY);
				auto st = alloc_struct32<clues::statfs64>();
				syscall32(SyscallNr32::FSTATFS64, fd, sizeof(*st), st);
			}))
		}, ENTRY_VERIFY_CB(FStatFSSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.size.has_value());
			VERIFY(sc.size->value() == sizeof(clues::statfs64));
			VERIFY(!sc.buf.status());
		}), EXIT_VERIFY_CB(FStatFSSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.buf.status().has_value());
			const auto &st = *sc.buf.status();
			VERIFY(st.valid());
			VERIFY(st.fsType() == cosmos::FileSystemStatus::Magic::PROC);
			VERIFY(st.nameLen() >= 255);
		}),
	},
	TestSpec{SystemCallNr::STATFS64, Invokers{
			I386_ONLY(([]() {
				struct statfs st;
				statfs("/proc", &st);
			}))
			I386_CROSS_ABI(([]() {
				auto st = alloc_struct32<clues::statfs64>();
				auto path = alloc_str32("/proc");
				syscall32(SyscallNr32::STATFS64, path, sizeof(*st), st);
			}))
		}, ENTRY_VERIFY_CB(StatFSSystemCall, {
			VERIFY(sc.path.data() == "/proc");
			VERIFY(sc.size.has_value());
			VERIFY(sc.size->value() == sizeof(clues::statfs64));
			VERIFY(!sc.buf.status());
		}), EXIT_VERIFY_CB(StatFSSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.buf.status().has_value());
			const auto &st = *sc.buf.status();
			VERIFY(st.valid());
			VERIFY(st.fsType() == cosmos::FileSystemStatus::Magic::PROC);
			VERIFY(st.nameLen() >= 255);
		}),
	},
#endif
	TestSpec{SystemCallNr::DUP, Invokers{
			[]() {
				if (dup(0) < 0) {
				}
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::DUP, 0);
			}))
		}, ENTRY_VERIFY_CB(DupSystemCall, {
			VERIFY(sc.oldfd.fd() == cosmos::FileNum{0});
		}), EXIT_VERIFY_CB(DupSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.retfd.fd() == FIRST_FD);
		}),
	},
#ifdef SYS_dup2
	TestSpec{SystemCallNr::DUP2, Invokers{
			[]() {
				(void)dup2(0, 50);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::DUP2, 0, 50);
			}))
		}, ENTRY_VERIFY_CB(Dup2SystemCall, {
			VERIFY(sc.oldfd.fd() == cosmos::FileNum{0});
			VERIFY(sc.newfd.fd() == cosmos::FileNum{50});
		}), EXIT_VERIFY_CB(Dup2SystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.retfd.fd() == cosmos::FileNum{50});
		}),
	},
#endif
	TestSpec{SystemCallNr::DUP3, Invokers{
			[]() {
				(void)dup3(0, 50, O_CLOEXEC);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::DUP3, 0, 50, O_CLOEXEC);
			}))
		}, ENTRY_VERIFY_CB(Dup3SystemCall, {
			VERIFY(sc.oldfd.fd() == cosmos::FileNum{0});
			VERIFY(sc.newfd.fd() == cosmos::FileNum{50});
			VERIFY(sc.flags.flags().raw() == O_CLOEXEC);
		}), EXIT_VERIFY_CB(Dup3SystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.retfd.fd() == cosmos::FileNum{50});
		})
	},
	TestSpec{SystemCallNr::GETCWD, Invokers{
			[]() {
				if (chdir("/tmp") < 0) {
					return;
				}
				char path[PATH_MAX];
				if (::getcwd(path, PATH_MAX) == NULL) {

				}
			},
			I386_CROSS_ABI(([]() {
				if (chdir("/tmp") < 0) {
					return;
				}

				auto path = alloc32<char*>(PATH_MAX);
				syscall32(SyscallNr32::GETCWD, path, PATH_MAX);
			}))
		}, ENTRY_VERIFY_CB(GetCWDSystemCall, {
			VERIFY(!sc.cwd.data());
			VERIFY(sc.bufsiz.value() == PATH_MAX);
		}), EXIT_VERIFY_CB(GetCWDSystemCall, {
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.cwd.data() == "/tmp");
			VERIFY(sc.filled.value() == sc.cwd.data()->size() + 1);
		}),
	},
	TestSpec{SystemCallNr::CHDIR, Invokers{
			[]() {
				if (::chdir("/tmp") < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				auto ncwd = alloc_str32("/tmp");
				syscall32(SyscallNr32::CHDIR, ncwd);
			}))
		}, ENTRY_VERIFY_CB(ChDirSystemCall, {
			VERIFY(sc.cwd.data() == "/tmp");
		}), EXIT_VERIFY_CB(ChDirSystemCall, {
			VERIFY(sc.hasResultValue());
		})
	},
	TestSpec{SystemCallNr::FCHDIR, Invokers{
			[]() {
				int fd = open("/tmp", O_RDONLY|O_DIRECTORY);
				if (::fchdir(fd) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_RDONLY|O_DIRECTORY);
				syscall32(SyscallNr32::FCHDIR, fd);
			}))
		}, ENTRY_VERIFY_CB(FChDirSystemCall, {
			VERIFY(sc.fd.fd() == FIRST_FD);
		}), EXIT_VERIFY_CB(FChDirSystemCall, {
			VERIFY(sc.hasResultValue());
		}),
	},
};

} // end ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
