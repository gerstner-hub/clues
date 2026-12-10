// test
#include "proc/signal.hxx"
#include "syscalls/prctl.hxx"
#include "../utils/syscalls.hxx"

// Linux
#include <elf.h>
#include <linux/fs.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>

// cosmos
#include <cosmos/memory.hxx>
#include <cosmos/compiler.hxx>

// clues
#include <clues/syscalls/io.hxx>
#include <clues/items/io.hxx>
#include <clues/private/kernel/time.hxx>
#include <clues/private/kernel/select.hxx>
#include <clues/private/kernel/sigset.hxx>

// test
#include <sys/poll.h>
#include <utils/types.hxx>

namespace {

using ABI = clues::ABI;

void call_newselect(const int sysnr) {
	int fd[2];
	if (pipe(fd) < 0) {
		return;
	}

	int readfd = fd[0];
	int writefd = fd[1];
	/* test the highest fdset bit */
	writefd = dup2(writefd, 1023);

	fd_set readset, writeset;

	FD_ZERO(&readset);
	FD_ZERO(&writeset);

	FD_SET(readfd, &readset);
	FD_SET(writefd, &writeset);

	canon_timeval tv;
	tv.tv_sec = 50;
	tv.tv_usec = 100;
	syscall(sysnr, writefd + 1,
			&readset, &writeset, nullptr, &tv);
}

template <class TIMESPEC=canon_timespec>
void call_pselect(const int sysnr=SYS_pselect6) {
	int fd[2];
	if (pipe(fd) < 0) {
		return;
	}

	int readfd = fd[0];
	int writefd = fd[1];
	writefd = dup2(writefd, 1023);

	fd_set readset, writeset;

	FD_ZERO(&readset);
	FD_ZERO(&writeset);

	FD_SET(readfd, &readset);
	FD_SET(writefd, &writeset);

	TIMESPEC ts;
	ts.tv_sec = 50;
	ts.tv_nsec = 100;
	sigset_t mask;
	sigemptyset(&mask);
	sigaddset(&mask, SIGQUIT);
	sigaddset(&mask, SIGINT);
	clues::sigset_argpack pack;
	pack.sigset = &mask;
	pack.size = 8;
	syscall(sysnr, writefd + 1, &readset, &writeset, nullptr, &ts, &pack);
}

#ifdef TEST_I386_EMU
template <class TIMESPEC=struct timespec>
void call_pselect32(const SyscallNr32 nr = SyscallNr32::PSELECT6) {
	int fd[2];
	if (pipe(fd) < 0) {
		return;
	}

	int readfd = fd[0];
	int writefd = fd[1];
	writefd = dup2(writefd, 1023);

	auto readset = alloc_struct32<fd_set>();
	auto writeset = alloc_struct32<fd_set>();;

	FD_SET(readfd, readset);
	FD_SET(writefd, writeset);

	auto ts32 = alloc_struct32<TIMESPEC>();
	ts32->tv_sec = 50;
	ts32->tv_nsec = 100;

	auto ss = alloc_struct32<sigset_t>();
	sigemptyset(ss);
	sigaddset(ss, SIGINT);
	sigaddset(ss, SIGQUIT);

	auto pack = alloc_struct32<clues::sigset_argpack32>();
	pack->sigset = (uint32_t)(uintptr_t)ss;
	pack->size = 8;

	syscall32(nr, writefd + 1, readset, writeset, NULL, ts32, pack);
}
#endif

void verify_select_base_entry(const clues::SelectSystemCallBase &sc) {
	VERIFY(sc.nfds.value() == 1024);
	VERIFY(sc.readfds.requestSet().has_value());
	VERIFY(!sc.readfds.eventSet().has_value());
	VERIFY(sc.writefds.requestSet().has_value());
	VERIFY(!sc.writefds.eventSet().has_value());
	VERIFY(!sc.exceptfds.requestSet().has_value());
	VERIFY(!sc.exceptfds.eventSet().has_value());
	const auto &readset = *sc.readfds.requestSet();
	const auto &writeset = *sc.writefds.requestSet();

	VERIFY(readset.isSet(FIRST_FD));
	VERIFY(!readset.isSet(SECOND_FD));
	VERIFY(!writeset.isSet(SECOND_FD));
	VERIFY(!writeset.isSet(FIRST_FD));
	VERIFY(writeset.isSet(cosmos::FileNum{1023}));
}

void verify_select_entry(const clues::SelectSystemCall &sc, bool is_old_select=false) {
	verify_select_base_entry(sc);
	VERIFY(sc.old_args.has_value() == is_old_select);
	VERIFY(sc.timeout.val().has_value());
	VERIFY(!sc.timeout.remaining().has_value());
	const auto &tv = *sc.timeout.val();
	VERIFY(tv.tv_sec == 50);
	VERIFY(tv.tv_usec == 100);
}

void verify_select_base_exit(const clues::SelectSystemCallBase &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.readfds.requestSet().has_value());
	VERIFY(sc.readfds.eventSet().has_value());
	VERIFY(sc.writefds.requestSet().has_value());
	VERIFY(sc.writefds.eventSet().has_value());
	VERIFY(!sc.exceptfds.requestSet().has_value());
	VERIFY(!sc.exceptfds.eventSet().has_value());
	const auto &readset = *sc.readfds.eventSet();
	const auto &writeset = *sc.writefds.eventSet();

	VERIFY(!readset.isSet(FIRST_FD));
	VERIFY(!readset.isSet(SECOND_FD));
	VERIFY(!writeset.isSet(SECOND_FD));
	VERIFY(!writeset.isSet(FIRST_FD));
	VERIFY(writeset.isSet(cosmos::FileNum{1023}));
}

void verify_select_exit(const clues::SelectSystemCall &sc, bool is_old_select=false) {
	verify_select_base_exit(sc);
	VERIFY(sc.old_args.has_value() == is_old_select);

	VERIFY(sc.timeout.val().has_value());
	VERIFY(sc.timeout.remaining().has_value());
}

void verify_pselect_entry(const clues::PSelectSystemCall &sc) {
	verify_select_base_entry(sc);
	VERIFY(sc.timeout.spec().has_value());
	VERIFY(!sc.timeout.remaining().has_value());
	const auto &ts = *sc.timeout.spec();
	VERIFY(ts.tv_sec == 50);
	VERIFY(ts.tv_nsec == 100);
	VERIFY(sc.sigmask.sigset().has_value());
	const auto &set = *sc.sigmask.sigset();
	VERIFY(set.isSet(cosmos::signal::INTERRUPT));
	VERIFY(set.isSet(cosmos::signal::QUIT));
	VERIFY(!set.isSet(cosmos::signal::SEGV));
}

void verify_pselect_exit(const clues::PSelectSystemCall &sc) {
	verify_select_base_exit(sc);
	VERIFY(sc.timeout.spec().has_value());
	VERIFY(sc.timeout.remaining().has_value());
}

void call_epoll_wait(std::function<void (int)> wait) {
	int efd = epoll_create(128);
	int pipes[2];
	if (pipe(pipes) < 0)
		return;
	if (write(pipes[1], "test", 4) != 4)
		return;
	struct epoll_event ev;
	cosmos::zero_object(ev);
	ev.events = EPOLLIN|EPOLLHUP;
	ev.data.fd = pipes[0];
	epoll_ctl(efd, EPOLL_CTL_ADD, pipes[0], &ev);
	ev.events = EPOLLOUT|EPOLLHUP;
	ev.data.fd = pipes[1];
	epoll_ctl(efd, EPOLL_CTL_ADD, pipes[1], &ev);
	wait(efd);
}

void verify_epoll_wait_entry(const clues::EPollWaitSystemCallBase &sc) {
	VERIFY(sc.epoll_fd.fd() == FIRST_FD);
	VERIFY(sc.max_events.value() == 2);
}

void verify_epoll_wait_exit(const clues::EPollWaitSystemCallBase &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.events_ready.value() == 2);
	const auto &events = sc.events.events();
	VERIFY(events.size() == 2);
	using enum clues::item::EPollEvent::Flag;
	using Flags = clues::item::EPollEvent::Flags;
	VERIFY(events[0].flags() == Flags{INPUT});
	VERIFY(events[0].dataAsFD() == SECOND_FD);
	VERIFY(events[1].flags() == Flags{OUTPUT});
	VERIFY(events[1].dataAsFD() == THIRD_FD);
}

void call_poll(std::function<void (struct pollfd *fds)> poll_cb, const bool mem32 = false) {
	int pipes[2];
	if (pipe(pipes) < 0)
		return;
	if (write(pipes[1], "test", 4) != 4)
		return;
	struct pollfd stack_fds[2];
	cosmos::zero_object(stack_fds);
	struct pollfd *fds = stack_fds;
	if (mem32) {
#ifdef TEST_I386_EMU
		fds = alloc32<struct pollfd*>(sizeof(struct pollfd) * 2);
		std::memset(fds, 0, sizeof(struct pollfd) * 2);
#endif
	}
	fds[0].fd = pipes[0];
	fds[0].events = POLLIN|POLLRDHUP;
	fds[1].fd = pipes[1];
	fds[1].events = POLLOUT|POLLHUP;
	poll_cb(fds);
}

void verify_poll_entry(const clues::PollSystemCallBase &sc) {
	VERIFY(sc.nfds.value() == 2);
	VERIFY(sc.fds.fds().size() == 2);
	const auto &fds = sc.fds.fds();
	const auto &fd0 = fds[0];
	const auto &fd1 = fds[1];
	VERIFY(fd0.asFileNum() == FIRST_FD);
	VERIFY(fd1.asFileNum() == SECOND_FD);
	using enum clues::item::PollFDs::Event;
	using Events = clues::item::PollFDs::Events;
	VERIFY(fd0.reqEvents() == Events{IN, RDHUP});
	VERIFY(fd1.reqEvents() == Events{OUT, HUP});
}

void call_ppoll(std::function<void (struct pollfd *fds, sigset_t *ss)> ppoll_cb,
		const bool mem32 = false) {
	call_poll([mem32, ppoll_cb](struct pollfd *fds) {
		sigset_t stack_ss;
		sigset_t *ss = &stack_ss;
		if (mem32) {
#ifdef TEST_I386_EMU
			ss = alloc_struct32<sigset_t>();
#endif
		}

		sigemptyset(ss);
		sigaddset(ss, SIGUSR1);
		sigaddset(ss, SIGTERM);

		ppoll_cb(fds, ss);
	}, mem32);
}

void verify_ppoll_entry(const clues::PPollSystemCall &sc) {
	verify_poll_entry(sc);
	const auto &ts = *sc.timeout.spec();
	VERIFY(ts.tv_sec == 0);
	VERIFY(ts.tv_nsec == 100000);
	VERIFY(sc.sigmask.sigset().has_value());
	const auto &set = *sc.sigmask.sigset();
	VERIFY(set.isSet(cosmos::signal::USR1));
	VERIFY(set.isSet(cosmos::signal::TERMINATE));
	VERIFY(!set.isSet(cosmos::signal::SEGV));
}

const std::vector<TestSpecPtr> TESTS{
	make_spec<clues::IoCtlSystemCall>(SystemCallNr::IOCTL, Invokers{
			[]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				int attr;
				ioctl(fd, FS_IOC_GETFLAGS, &attr);
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/", O_RDONLY|O_DIRECTORY);
				auto attr = alloc32<int*>(sizeof(int));
				/* this has the highest bit set, avoid any
				 * surprises by explicitly forcing it into an
				 * int32_t */
				constexpr int32_t flags = FS_IOC_GETFLAGS;
				syscall32(SyscallNr32::IOCTL, fd, flags, attr);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == cosmos::FileNum{FIRST_FD});
			VERIFY(sc.request.value() == FS_IOC_GETFLAGS);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::ReadSystemCall>(SystemCallNr::READ, Invokers{
			[]() {
				int fd = open("/etc/fstab", O_RDONLY);
				char buffer[1024];
				if (read(fd, buffer, sizeof(buffer)) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				auto path = alloc_str32("/etc/fstab");
				int fd = open(path, O_RDONLY);
				auto buffer = alloc32<char*>(1024);
				if (syscall32(SyscallNr32::READ, fd, buffer, 1024) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.count.value() == 1024);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.buf.availableBytes() > 0);
			VERIFY(sc.buf.data().size() <= sc.buf.availableBytes());
			VERIFY(sc.read.value() == sc.buf.availableBytes());
		})
	),
	make_spec<clues::ReadSystemCall>(SystemCallNr::READ, Invokers{
			[]() {
				int pipes[2];
				if (pipe2(pipes, O_NONBLOCK) < 0) {

				}
				char buffer[1024];
				if (read(pipes[0], buffer, sizeof(buffer)) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				auto pipes = *alloc_struct32<int[2]>();
				if (pipe2(pipes, O_NONBLOCK) < 0) {
				}
				auto buffer = alloc32<char*>(1024);
				if (syscall32(SyscallNr32::READ, pipes[0], buffer, 1024) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.count.value() == 1024);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasErrorCode());
			VERIFY(sc.buf.availableBytes() == 0);
			VERIFY(sc.buf.data().empty());
		}),
		"failed read"
	),
	make_spec<clues::ReadVSystemCall>(SystemCallNr::READV, Invokers{
			[]() {
				int pipes[2];
				if (pipe2(pipes, 0) < 0) {

				}

				constexpr std::string_view DATA{"test"};

				if (::write(pipes[1], DATA.data(), DATA.size()) != DATA.size()) {

				}

				char buf1[128];
				char buf2[200];
				struct iovec vec[2];
				vec[0].iov_base = (void*)buf1;
				vec[0].iov_len = sizeof(buf1);
				vec[1].iov_base = (void*)buf2;
				vec[1].iov_len = sizeof(buf2);
				if (::readv(pipes[0], vec,
							sizeof(vec) / sizeof(struct iovec)) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				auto pipes = *alloc_struct32<int[2]>();
				if (pipe2(pipes, 0) < 0) {
				}
				auto buf1 = alloc32<char*>(128);
				auto buf2 = alloc32<char*>(200);
				auto data = alloc_str32("test");
				if (write(pipes[1], data, 4) != 4) {

				}

				auto vec = *alloc_struct32<clues::iovec32[2]>();
				vec[0].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec[0].iov_len = 128;
				vec[1].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf2));
				vec[1].iov_len = 200;
				if (syscall32(SyscallNr32::READV, pipes[0], vec, 2) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].len == 128);
			VERIFY(buffers[0].filled == 0);
			VERIFY(buffers[1].len == 200);
			VERIFY(buffers[1].filled == 0);
			VERIFY(sc.iov_count.value() == NUM_VECS);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].filled == 4);
			VERIFY(buffers[1].filled == 0);
			VERIFY(sc.read.value() == 4);
			const std::string_view data{(const char*)buffers[0].data.data(), buffers[0].data.size()};
			VERIFY(data == "test");
		})
	),
	make_spec<clues::ReadVSystemCall>(SystemCallNr::READV, Invokers{
			[]() {
				int pipes[2];
				if (pipe2(pipes, O_NONBLOCK) < 0) {

				}

				char buf1[128];
				char buf2[200];
				struct iovec vec[2];
				vec[0].iov_base = (void*)buf1;
				vec[0].iov_len = sizeof(buf1);
				vec[1].iov_base = (void*)buf2;
				vec[1].iov_len = sizeof(buf2);
				if (::readv(pipes[0], vec,
							sizeof(vec) / sizeof(struct iovec)) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				auto pipes = *alloc_struct32<int[2]>();
				if (pipe2(pipes, O_NONBLOCK) < 0) {
				}
				auto buf1 = alloc32<char*>(128);
				auto buf2 = alloc32<char*>(200);

				auto vec = *alloc_struct32<clues::iovec32[2]>();
				vec[0].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec[0].iov_len = 128;
				vec[1].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf2));
				vec[1].iov_len = 200;
				if (syscall32(SyscallNr32::READV, pipes[0], vec, 2) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].len == 128);
			VERIFY(buffers[0].filled == 0);
			VERIFY(buffers[1].len == 200);
			VERIFY(buffers[1].filled == 0);
			VERIFY(sc.iov_count.value() == NUM_VECS);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasErrorCode());
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].filled == 0);
			VERIFY(buffers[1].filled == 0);
			VERIFY(sc.read.value() == 0);
		}),
		"failed read"
	),
	make_spec<clues::PReadVSystemCall>(SystemCallNr::PREADV, Invokers{
			[]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);

				if (fd < 0)
					return;

				constexpr std::string_view DATA{"test data for positioned vector read"};

				if (::write(fd, DATA.data(), DATA.size()) != DATA.size()) {
					return;
				}

				char buf1[10];
				char buf2[20];
				struct iovec vec[2];
				vec[0].iov_base = (void*)buf1;
				vec[0].iov_len = sizeof(buf1);
				vec[1].iov_base = (void*)buf2;
				vec[1].iov_len = sizeof(buf2);
				if (::preadv(fd, vec, sizeof(vec) / sizeof(struct iovec), 5) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);
				auto buf1 = alloc32<char*>(10);
				auto buf2 = alloc32<char*>(20);
				auto data = alloc_str32("test data for positioned vector read");
				const ssize_t len = strlen(data);
				if (write(fd, data, len) != len) {
					return;
				}

				auto vec = *alloc_struct32<clues::iovec32[2]>();
				vec[0].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec[0].iov_len = 10;
				vec[1].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf2));
				vec[1].iov_len = 20;
				if (syscall32(SyscallNr32::PREADV, fd, vec, 2, 5, 0) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].len == 10);
			VERIFY(buffers[0].filled == 0);
			VERIFY(buffers[1].len == 20);
			VERIFY(buffers[1].filled == 0);
			VERIFY(sc.iov_count.value() == NUM_VECS);
			VERIFY(sc.offset.value() == 5);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].filled == 10);
			VERIFY(buffers[1].filled == 20);
			VERIFY(sc.read.value() == 30);
		})
	),
	make_spec<clues::PReadVSystemCall>(SystemCallNr::PREADV, Invokers{
			[]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);

				if (fd < 0)
					return;

				char buf[64];
				struct iovec vec;
				vec.iov_base = (void*)buf;
				vec.iov_len = sizeof(buf);
				if (::preadv(fd, &vec, 1, LARGE_OFFSET64) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);

				auto buf = alloc32<char*>(20);
				auto vec = alloc_struct32<clues::iovec32>();
				vec->iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf));
				vec->iov_len = 20;
				/* large offset composed of 1 high bit and one low bit */
				if (syscall32(SyscallNr32::PREADV, fd, vec, 1, 2, 1) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.offset.value() == LARGE_OFFSET64);
		}), on_exit([](Tracee &, const auto &sc) {
			(void)sc;
		}),
		"64-bit offset"
	),
	make_spec<clues::PReadV2SystemCall>(SystemCallNr::PREADV2, Invokers{
			[]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);

				if (fd < 0)
					return;

				constexpr std::string_view DATA{"test data for positioned vector read"};

				if (::write(fd, DATA.data(), DATA.size()) != DATA.size()) {
					return;
				}

				char buf1[10];
				char buf2[20];
				struct iovec vec[2];
				vec[0].iov_base = (void*)buf1;
				vec[0].iov_len = sizeof(buf1);
				vec[1].iov_base = (void*)buf2;
				vec[1].iov_len = sizeof(buf2);
				if (::preadv2(fd, vec, sizeof(vec) / sizeof(struct iovec), 5, RWF_HIPRI) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);
				auto buf1 = alloc32<char*>(10);
				auto buf2 = alloc32<char*>(20);
				auto data = alloc_str32("test data for positioned vector read");
				const ssize_t len = strlen(data);
				if (write(fd, data, len) != len) {
					return;
				}

				auto vec = *alloc_struct32<clues::iovec32[2]>();
				vec[0].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec[0].iov_len = 10;
				vec[1].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf2));
				vec[1].iov_len = 20;
				if (syscall32(SyscallNr32::PREADV2, fd, vec, 2, 5, 0, RWF_HIPRI) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].len == 10);
			VERIFY(buffers[0].filled == 0);
			VERIFY(buffers[1].len == 20);
			VERIFY(buffers[1].filled == 0);
			VERIFY(sc.iov_count.value() == NUM_VECS);
			VERIFY(sc.offset.value() == 5);
			VERIFY(sc.flags.flags() == cosmos::StreamIO::ReadWriteFlag::HIGH_PRIO);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].filled == 10);
			VERIFY(buffers[1].filled == 20);
			VERIFY(sc.read.value() == 30);
		})
	),
	make_spec<clues::WriteSystemCall>(SystemCallNr::WRITE, Invokers{
			[]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				const char buffer[] = "abcdefgh";
				if (write(fd, buffer, sizeof(buffer)) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				auto buffer = alloc_str32("abcdefgh");
				syscall32(SyscallNr32::WRITE, fd, buffer, strlen(buffer) + 1);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.buf.data().size() == 9);
			std::string s;
			for (const auto byte: sc.buf.data()) {
				const auto ch = static_cast<char>(byte);
				if (ch)
					s.push_back(ch);
			}
			VERIFY(s == "abcdefgh");
			VERIFY(sc.count.value() == 9);
			VERIFY(sc.buf.availableBytes() == 9);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			// partial writes should not occur here
			VERIFY(sc.written.value() == 9);
		})
	),
	make_spec<clues::WriteVSystemCall>(SystemCallNr::WRITEV, Invokers{
			[]() {
				int pipes[2];
				if (pipe2(pipes, 0) < 0) {

				}

				constexpr std::string_view DATA1{"test1"};
				constexpr std::string_view DATA2{"test20"};

				struct iovec vec[2];
				vec[0].iov_base = (void*)DATA1.data();
				vec[0].iov_len = DATA1.size();
				vec[1].iov_base = (void*)DATA2.data();
				vec[1].iov_len = DATA2.size();

				if (::writev(pipes[1], vec, sizeof(vec) / sizeof(struct iovec)) != DATA1.size() + DATA2.size()) {

				}

			},
			I386_CROSS_ABI(([]() {
				auto pipes = *alloc_struct32<int[2]>();
				if (pipe2(pipes, 0) < 0) {
				}
				auto buf1 = alloc_str32("test1");
				auto buf2 = alloc_str32("test20");

				auto vec = *alloc_struct32<clues::iovec32[2]>();
				vec[0].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec[0].iov_len = 5;
				vec[1].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf2));
				vec[1].iov_len = 6;
				if (syscall32(SyscallNr32::WRITEV, pipes[1], vec, 2) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.fd.fd() == SECOND_FD);
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].len == 5);
			VERIFY(buffers[0].filled == 5);
			VERIFY(buffers[1].len == 6);
			VERIFY(buffers[1].filled == 6);
			VERIFY(sc.iov_count.value() == NUM_VECS);
			const std::string_view data1{(const char*)buffers[0].data.data(), buffers[0].data.size()};
			const std::string_view data2{(const char*)buffers[1].data.data(), buffers[1].data.size()};
			VERIFY(data1 == "test1");
			VERIFY(data2 == "test20");
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.written.value() == 11);
		})
	),
	make_spec<clues::PWriteVSystemCall>(SystemCallNr::PWRITEV, Invokers{
			[]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				if (fd < 0)
					return;

				constexpr std::string_view DATA1{"test1"};
				constexpr std::string_view DATA2{"test20"};

				struct iovec vec[2];
				vec[0].iov_base = (void*)DATA1.data();
				vec[0].iov_len = DATA1.size();
				vec[1].iov_base = (void*)DATA2.data();
				vec[1].iov_len = DATA2.size();

				if (::pwritev(fd, vec, sizeof(vec) /
							sizeof(struct iovec), 15) != DATA1.size() + DATA2.size()) {
					return;
				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				auto buf1 = alloc_str32("test1");
				auto buf2 = alloc_str32("test20");

				auto vec = *alloc_struct32<clues::iovec32[2]>();
				vec[0].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec[0].iov_len = 5;
				vec[1].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf2));
				vec[1].iov_len = 6;
				if (syscall32(SyscallNr32::PWRITEV, fd, vec, 2, 15, 0) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].len == 5);
			VERIFY(buffers[0].filled == 5);
			VERIFY(buffers[1].len == 6);
			VERIFY(buffers[1].filled == 6);
			VERIFY(sc.iov_count.value() == NUM_VECS);
			VERIFY(sc.offset.value() == 15);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.written.value() == 11);
		})
	),
	make_spec<clues::PWriteVSystemCall>(SystemCallNr::PWRITEV, Invokers{
			[]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				if (fd < 0)
					return;

				constexpr std::string_view DATA1{"test1"};

				struct iovec vec;
				vec.iov_base = (void*)DATA1.data();
				vec.iov_len = DATA1.size();

				if (::pwritev(fd, &vec, 1, LARGE_OFFSET64) < 0) {
					return;
				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				auto buf1 = alloc_str32("test1");

				auto vec = alloc_struct32<clues::iovec32>();
				vec->iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec->iov_len = 5;
				/* 64-bit offset comprised of 1 high bit and 1 low bit */
				if (syscall32(SyscallNr32::PWRITEV, fd, vec, 1, 2, 1) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.offset.value() == LARGE_OFFSET64);
		}), on_exit([](Tracee &, const auto &sc) {
			(void)sc;
		}),
		"64-bit offset"
	),
	make_spec<clues::PWriteV2SystemCall>(SystemCallNr::PWRITEV2, Invokers{
			[]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				if (fd < 0)
					return;

				constexpr std::string_view DATA1{"test1"};
				constexpr std::string_view DATA2{"test20"};

				struct iovec vec[2];
				vec[0].iov_base = (void*)DATA1.data();
				vec[0].iov_len = DATA1.size();
				vec[1].iov_base = (void*)DATA2.data();
				vec[1].iov_len = DATA2.size();

				if (::pwritev2(fd, vec, sizeof(vec) / sizeof(struct iovec), 15, RWF_HIPRI) != DATA1.size() + DATA2.size()) {
					return;
				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				auto buf1 = alloc_str32("test1");
				auto buf2 = alloc_str32("test20");

				auto vec = *alloc_struct32<clues::iovec32[2]>();
				vec[0].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf1));
				vec[0].iov_len = 5;
				vec[1].iov_base = static_cast<uint32_t>(reinterpret_cast<intptr_t>(buf2));
				vec[1].iov_len = 6;
				if (syscall32(SyscallNr32::PWRITEV2, fd, vec, 2, 15, 0, RWF_HIPRI) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			constexpr auto NUM_VECS = 2;
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.iov.count() == NUM_VECS);
			const auto &buffers = sc.iov.buffers();
			VERIFY(buffers.size() == NUM_VECS);
			VERIFY(buffers[0].len == 5);
			VERIFY(buffers[0].filled == 5);
			VERIFY(buffers[1].len == 6);
			VERIFY(buffers[1].filled == 6);
			VERIFY(sc.iov_count.value() == NUM_VECS);
			VERIFY(sc.offset.value() == 15);
			VERIFY(sc.flags.flags() == cosmos::StreamIO::ReadWriteFlag::HIGH_PRIO);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.written.value() == 11);
		})
	),
	make_spec<clues::PRead64SystemCall>(SystemCallNr::PREAD64, Invokers{
			[]() {
				int fd = open("/etc/fstab", O_RDONLY);
				char buffer[1024];
				if (pread(fd, buffer, sizeof(buffer), 100) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				auto path = alloc_str32("/etc/fstab");
				int fd = open(path, O_RDONLY);
				auto buffer = alloc32<char*>(1024);
				if (syscall32(SyscallNr32::PREAD64, fd, buffer, 1024, 100) < 0) {
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.count.value() == 1024);
			VERIFY(sc.offset.value() == 100);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.buf.availableBytes() > 0);
			VERIFY(sc.buf.data().size() <= sc.buf.availableBytes());
			VERIFY(sc.read.value() == sc.buf.availableBytes());
		})
	),
	make_spec<clues::PWrite64SystemCall>(SystemCallNr::PWRITE64, Invokers{
			[]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				const char buffer[] = "abcdefgh";
				if (write(fd, buffer, sizeof(buffer)) < 0) {

				}
				if (pwrite(fd, buffer, sizeof(buffer), sizeof(buffer) / 2) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_WRONLY|O_TMPFILE|O_CLOEXEC, 0600);
				auto buffer = alloc_str32("abcdefgh");
				syscall32(SyscallNr32::WRITE, fd, buffer, strlen(buffer) + 1);
				syscall32(SyscallNr32::PWRITE64, fd, buffer, strlen(buffer) + 1, (strlen(buffer) + 1) / 2);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.buf.data().size() == 9);
			std::string s;
			for (const auto byte: sc.buf.data()) {
				const auto ch = static_cast<char>(byte);
				if (ch)
					s.push_back(ch);
			}
			VERIFY(s == "abcdefgh");
			VERIFY(sc.count.value() == 9);
			VERIFY(sc.buf.availableBytes() == 9);
			VERIFY(sc.offset.value() == (off_t)sc.count.value() / 2);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			// partial writes should not occur here
			VERIFY(sc.written.value() == 9);
		})
	),
	make_spec<clues::LSeekSystemCall>(SystemCallNr::LSEEK, Invokers{
			[]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);

				constexpr std::string_view DATA{"arbitrary data for testing lseek"};

				if (::write(fd, DATA.data(), DATA.size()) != DATA.size()) {
					return;
				}

				syscall(SYS_lseek, fd, -10L, SEEK_END);
			},
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);
				constexpr std::string_view DATA{"arbitrary data for testing lseek"};
				if (::write(fd, DATA.data(), DATA.size()) != DATA.size()) {
					return;
				}

				syscall32(SyscallNr32::LSEEK, fd, -10L, SEEK_END);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.offset.value() == -10);
			VERIFY(sc.whence.type() == cosmos::StreamIO::SeekType::END);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_offset.value() == 22);
		})
	),
	make_spec<clues::LLSeekSystemCall>(SystemCallNr::LLSEEK, Invokers{
			I386_ONLY(([]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);

				constexpr std::string_view DATA{"arbitrary data for testing lseek"};

				if (::write(fd, DATA.data(), DATA.size()) != DATA.size()) {
					return;
				}

				/* this will automatically be translated into llseek() by glibc */
				lseek(fd, LARGE_OFFSET64, SEEK_SET);
			}))
			I386_CROSS_ABI(([]() {
				int fd = open("/tmp", O_TMPFILE|O_RDWR|O_CLOEXEC, 0600);
				constexpr std::string_view DATA{"arbitrary data for testing lseek"};
				if (::write(fd, DATA.data(), DATA.size()) != DATA.size()) {
					return;
				}

				auto new_off = alloc_struct32<off_t>();

				syscall32(SyscallNr32::LLSEEK, fd, 1, 2, new_off, SEEK_SET);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.fd.fd() == FIRST_FD);
			VERIFY(sc.offset.value() == LARGE_OFFSET64);
			VERIFY(sc.whence.type() == cosmos::StreamIO::SeekType::SET);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
#ifdef CLUES_HAVE_PIPE1
	make_spec<clues::PipeSystemCall>(SystemCallNr::PIPE, Invokers{
			InvokerConfig{[]() {
				int pipes[2];
				TWICE({
					syscall(SYS_pipe, pipes);
					close(pipes[0]);
					close(pipes[1]);
				});
				}, IgnoreCalls{3}},
			I386_CROSS_ABI(([]() {
				auto pipes = *alloc_struct32<int[2]>();
				TWICE({
					syscall32(SyscallNr32::PIPE, pipes);
					close(pipes[0]);
					close(pipes[1]);
				});
				}), IgnoreCalls{4})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.ends.readEnd() == cosmos::FileNum::INVALID);
			VERIFY(sc.ends.writeEnd() == cosmos::FileNum::INVALID);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.ends.readEnd() == FIRST_FD);
			VERIFY(sc.ends.writeEnd() == SECOND_FD);
		})
	),
#endif
	make_spec<clues::Pipe2SystemCall>(SystemCallNr::PIPE2, Invokers{
			InvokerConfig{[]() {
				int pipes[2];
				TWICE({
					if (pipe2(pipes, O_CLOEXEC|O_NONBLOCK) < 0) {
						_exit(1);
					}
					close(pipes[0]);
					close(pipes[1]);
				})}, IgnoreCalls{3}},
			I386_CROSS_ABI(([]() {
				auto pipes = *alloc_struct32<int[2]>();
				TWICE({
					syscall32(SyscallNr32::PIPE2, pipes, O_CLOEXEC|O_NONBLOCK);
					close(pipes[0]);
					close(pipes[1]);
				});
				}), IgnoreCalls{4})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.ends.readEnd() == cosmos::FileNum::INVALID);
			VERIFY(sc.ends.writeEnd() == cosmos::FileNum::INVALID);
			const auto flags = sc.flags.flags();
			using enum clues::item::PipeFlags::Flag;
			VERIFY(flags == clues::item::PipeFlags::Flags{CLOEXEC, NONBLOCK});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.ends.readEnd() == FIRST_FD);
			VERIFY(sc.ends.writeEnd() == SECOND_FD);
		})
	),
#ifdef SYS_eventfd
	make_spec<clues::EventFDSystemCall>(SystemCallNr::EVENTFD, Invokers{
			[]() {
				int fd = syscall(SYS_eventfd, 14);
				close(fd);
			},
			I386_CROSS_ABI(([]() {
				int fd = syscall32(SyscallNr32::EVENTFD, 14);
				close(fd);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.initval.value() == 14);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	),
#endif
	make_spec<clues::EventFD2SystemCall>(SystemCallNr::EVENTFD2, Invokers{
			[]() {
				int fd = eventfd(14, EFD_CLOEXEC);
				close(fd);
			},
			I386_CROSS_ABI(([]() {
				int fd = syscall32(SyscallNr32::EVENTFD2, 14, EFD_CLOEXEC);
				close(fd);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.initval.value() == 14);
			VERIFY(sc.flags.flags() == cosmos::EventFile::Flag::CLOSE_ON_EXEC);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	),
#ifdef SYS_select
	/* new select on non-legacy ABIs */
	make_spec<clues::SelectSystemCall>(SystemCallNr::SELECT, Invokers{
			ABI64_ONLY(([]() {
				call_newselect(SYS_select);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_select_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_select_exit(sc);
		})
	),
	/* new select on legacy ABIs */
	make_spec<clues::SelectSystemCall>(SystemCallNr::NEWSELECT, Invokers{
			I386_ONLY(([]() {
				call_newselect(SYS__newselect);
			}))
			I386_CROSS_ABI(([]() {
				int fd[2];
				if (pipe(fd) < 0) {
					return;
				}

				int readfd = fd[0];
				int writefd = fd[1];
				writefd = dup2(writefd, 1023);

				auto readset = alloc_struct32<fd_set>();
				auto writeset = alloc_struct32<fd_set>();;

				FD_ZERO(readset);
				FD_ZERO(writeset);

				FD_SET(readfd, readset);
				FD_SET(writefd, writeset);

				auto tv = alloc_struct32<clues::timeval32>();
				tv->tv_sec = 50;
				tv->tv_usec = 100;
				syscall32(SyscallNr32::NEWSELECT, writefd + 1,
						readset, writeset, nullptr, tv);
				}
			))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_select_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_select_exit(sc);
		})
	),
	/* old select on legacy ABIs */
	make_spec<clues::SelectSystemCall>(SystemCallNr::SELECT, Invokers{
			I386_ONLY(([]() {
				int fd[2];
				if (pipe(fd) < 0) {
					return;
				}

				int readfd = fd[0];
				int writefd = fd[1];
				writefd = dup2(writefd, 1023);

				fd_set readset, writeset;

				FD_ZERO(&readset);
				FD_ZERO(&writeset);

				FD_SET(readfd, &readset);
				FD_SET(writefd, &writeset);

				canon_timeval tv;
				tv.tv_sec = 50;
				tv.tv_usec = 100;
				clues::select_arg_struct args;

				args.nfds = writefd + 1;
				args.readset = reinterpret_cast<uint32_t>(&readset);
				args.writeset = reinterpret_cast<uint32_t>(&writeset);
				args.exceptset = 0;
				args.timeval = reinterpret_cast<uint32_t>(&tv);

				syscall(SYS_select, &args);
			}))
			I386_CROSS_ABI(([]() {
				int fd[2];
				if (pipe(fd) < 0) {
					return;
				}

				int readfd = fd[0];
				int writefd = fd[1];
				writefd = dup2(writefd, 1023);

				auto readset = alloc_struct32<fd_set>();
				auto writeset = alloc_struct32<fd_set>();;

				FD_SET(readfd, readset);
				FD_SET(writefd, writeset);

				auto tv = alloc_struct32<clues::timeval32>();
				tv->tv_sec = 50;
				tv->tv_usec = 100;
				auto args = alloc_struct32<
					clues::select_arg_struct>();

				args->nfds = writefd + 1;
				args->readset = (uintptr_t)(readset);
				args->writeset = (uintptr_t)(writeset);
				args->exceptset = 0;
				args->timeval = (uintptr_t)(tv);

				syscall32(SyscallNr32::SELECT, args);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_select_entry(sc, true);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_select_exit(sc, true);
		}),
		"oldselect"
	),
#endif // SYS_select
	/* available on all ABIs, but uses 32-bit timespec on I386 */
	make_spec<clues::PSelectSystemCall>(SystemCallNr::PSELECT6, Invokers{
			[]() {
				call_pselect<>();
			},
			I386_CROSS_ABI(([]() {
				call_pselect32<clues::timespec32>();
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_pselect_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_pselect_exit(sc);
		})
	),
	/* variant on I386 using 64-bit timespec */
	make_spec<clues::PSelectSystemCall>(SystemCallNr::PSELECT6_TIME64, Invokers{
			I386_ONLY(([]() {
				call_pselect<clues::timespec64>(SYS_pselect6_time64);
			}))
			I386_CROSS_ABI(([]() {
				call_pselect32<clues::timespec64>(SyscallNr32::PSELECT6_TIME64);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_pselect_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_pselect_exit(sc);
		})
	),
#ifndef COSMOS_AARCH64
	make_spec<clues::EPollCreateSystemCall>(SystemCallNr::EPOLL_CREATE, Invokers{
			[]() {
				::epoll_create(128);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::EPOLL_CREATE, 128);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(!sc.flags);
			VERIFY(sc.size);
			VERIFY(sc.size->value() == 128);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	),
#endif
	make_spec<clues::EPollCreateSystemCall>(SystemCallNr::EPOLL_CREATE1, Invokers{
			[]() {
				::epoll_create1(EPOLL_CLOEXEC);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::EPOLL_CREATE1, EPOLL_CLOEXEC);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.flags);
			VERIFY(!sc.size);
			VERIFY(sc.flags->flags().raw() == EPOLL_CLOEXEC);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.new_fd.fd() == FIRST_FD);
		})
	),
	make_spec<clues::EPollCtlSystemCall>(SystemCallNr::EPOLL_CTL, Invokers{
			[]() {
				int efd = ::epoll_create(128);
				struct epoll_event ev;
				ev.events = EPOLLIN|EPOLLHUP;
				ev.data.ptr = (void*)0x1234;
				epoll_ctl(efd, EPOLL_CTL_ADD, 0, &ev);
			},
			I386_CROSS_ABI(([]() {
				int efd = epoll_create(128);
				auto ev = alloc_struct32<struct epoll_event>();
				ev->events = EPOLLIN|EPOLLHUP;
				ev->data.ptr = (void*)0x1234;
				syscall32(SyscallNr32::EPOLL_CTL, efd, EPOLL_CTL_ADD, 0, ev);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.epoll_fd.fd() == FIRST_FD);
			VERIFY(sc.op.operation() == clues::item::EPollOperation::ADD);
			VERIFY(sc.fd.fd() == cosmos::FileNum{0});
			const auto &ev = *sc.event.event();
			VERIFY(ev.data.ptr == (void*)0x1234);
			using enum clues::item::EPollEvent::Flag;
			VERIFY(ev.flags() == clues::item::EPollEvent::Flags{INPUT, HANGUP});
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
#ifdef SYS_epoll_wait
	make_spec<clues::EPollWaitSystemCall>(SystemCallNr::EPOLL_WAIT, Invokers{
			[]() {
				call_epoll_wait([](int efd) {
					struct epoll_event ev[2];
					epoll_wait(efd, ev, 2, 100);
				});
			},
			I386_CROSS_ABI(([]() {
				call_epoll_wait([](int efd) {
					auto evp = alloc_struct32<struct epoll_event[2]>();
					auto &ev = *evp;
					syscall32(SyscallNr32::EPOLL_WAIT, efd, ev, 2, 100);
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_epoll_wait_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_epoll_wait_exit(sc);
			VERIFY(sc.timeout_ms.value() == 100);
		})
	),
#endif
	make_spec<clues::EPollPWaitSystemCall>(SystemCallNr::EPOLL_PWAIT, Invokers{
			[]() {
				call_epoll_wait([](int efd) {
					struct epoll_event ev[2];
					sigset_t ss;
					sigemptyset(&ss);
					sigaddset(&ss, SIGTERM);
					epoll_pwait(efd, ev, 2, 100, &ss);
				});
			},
			I386_CROSS_ABI(([]() {
				call_epoll_wait([](int efd) {
					auto evp = alloc_struct32<struct epoll_event[2]>();
					auto &ev = *evp;
					auto ss = alloc_struct32<sigset_t>();
					sigemptyset(ss);
					sigaddset(ss, SIGTERM);
					syscall32(SyscallNr32::EPOLL_PWAIT, efd, ev, 2, 100, ss, 8);
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_epoll_wait_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_epoll_wait_exit(sc);
			VERIFY(sc.timeout_ms.value() == 100);
			VERIFY(sc.sigmask.sigset()->isSet(cosmos::signal::TERMINATE));
		})
	),
	make_spec<clues::EPollPWait2SystemCall>(SystemCallNr::EPOLL_PWAIT2, Invokers{
			[]() {
				call_epoll_wait([](int efd) {
					struct epoll_event ev[2];
					sigset_t ss;
					sigemptyset(&ss);
					sigaddset(&ss, SIGTERM);
					struct timespec ts;
					ts.tv_sec = 0;
					ts.tv_nsec = 100000;
					epoll_pwait2(efd, ev, 2, &ts, &ss);
				});
			},
			I386_CROSS_ABI(([]() {
				call_epoll_wait([](int efd) {
					auto evp = alloc_struct32<struct epoll_event[2]>();
					auto &ev = *evp;
					/* this always uses the 64-bit timespec */
					auto ts = alloc_struct32<struct timespec>();
					ts->tv_sec = 0;
					ts->tv_nsec = 100000;
					auto ss = alloc_struct32<sigset_t>();
					sigemptyset(ss);
					sigaddset(ss, SIGTERM);
					syscall32(SyscallNr32::EPOLL_PWAIT2, efd, ev, 2, ts, ss, 8);
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_epoll_wait_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_epoll_wait_exit(sc);
			const auto &ts = *sc.timeout.spec();
			VERIFY(ts.tv_sec == 0);
			VERIFY(ts.tv_nsec == 100000);
			VERIFY(sc.sigmask.sigset()->isSet(cosmos::signal::TERMINATE));
		})
	),
#ifndef COSMOS_AARCH64
	make_spec<clues::PollSystemCall>(SystemCallNr::POLL, Invokers{
			[]() {
				call_poll([](struct pollfd fds[2]) {
					::poll(fds, 2, 100);
				});
			},
			I386_CROSS_ABI(([]() {
				call_poll([](struct pollfd fds[2]) {
					syscall32(SyscallNr32::POLL, fds, 2, 100);
				}, true);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_poll_entry(sc);
			VERIFY(sc.timeout_ms.value() == 100);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.events_ready.value() == 2);
		})
	),
#endif
	make_spec<clues::PPollSystemCall>(SystemCallNr::PPOLL, Invokers{
			[]() {
				call_ppoll([](struct pollfd *fds, sigset_t *ss) {
					struct timespec ts;
					ts.tv_sec = 0;
					ts.tv_nsec = 100000;
					::ppoll(fds, 2, &ts, ss);
				});
			},
			I386_CROSS_ABI(([]() {
				call_ppoll([](struct pollfd *fds, sigset_t *ss) {
					auto ts = alloc_struct32<clues::timespec32>();
					ts->tv_sec = 0;
					ts->tv_nsec = 100000;
					syscall32(SyscallNr32::PPOLL, fds, 2, ts, ss, 8);
				}, true);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_ppoll_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.events_ready.value() == 2);
		})
	),
	/* variant on I386 using 64-bit timespec */
	make_spec<clues::PPollSystemCall>(SystemCallNr::PPOLL_TIME64, Invokers{
			I386_ONLY(([]() {
				call_ppoll([](struct pollfd *fds, sigset_t *ss) {
					struct timespec ts;
					ts.tv_sec = 0;
					ts.tv_nsec = 100000;
					syscall(SYS_ppoll_time64, fds, 2, &ts, ss, 8);
				});
			}))
			I386_CROSS_ABI(([]() {
				call_ppoll([](struct pollfd *fds, sigset_t *ss) {
					auto ts = alloc_struct32<struct timespec>();
					ts->tv_sec = 0;
					ts->tv_nsec = 100000;
					syscall32(SyscallNr32::PPOLL_TIME64, fds, 2, ts, ss, 8);
				}, true);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_ppoll_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.events_ready.value() == 2);
		})
	),
};

} // end anon ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
