// test
#include "../utils/syscalls.hxx"
#include "../utils/socketcall.inl"
#include "../utils/types.hxx"

// cosmos
#include <cosmos/compiler.hxx>
#include <cosmos/net/unix/aux.hxx>

// clues
#include <clues/items/net.hxx>
#include <clues/items/sockopt.hxx>
#include <clues/private/kernel/msghdr.hxx>
#include <clues/private/kernel/filter.hxx>

// Linux
#include <sys/socket.h>
#include <linux/net.h>

using namespace std::literals;

namespace {

constexpr std::string_view UNIX_PATH{"\0clues-test"sv};
const std::string_view UNIX_SENDER{"\0send", 5};
const std::string_view UNIX_RECEIVER{"\0recv", 5};
constexpr std::string_view SEND_DATA{"testdata"};
using SocketCB = std::function<void(int)>;
using SocketPairCB = std::function<void(int, int)>;
constexpr auto NUM_MULTI_MSGS = 2;
constexpr auto RECV_BUF_LEN = 1024;

using sock_timeval = clues::item::NewTimeValSockOptBase::sock_timeval;

namespace testvalues {
	constexpr int PEEK_OFF = 13;
	std::string DEV{"lo"};
	struct sock_filter FILTER = BPF_STMT(BPF_RET | BPF_K, 0);
	constexpr struct linger LINGER {
		.l_onoff = true,
		.l_linger = 50
	};
	socklen_t socklen;
#ifdef COSMOS_X86_64
	auto socklen32 = alloc_scalar32<socklen_t>();
#endif
	canon_timeval old_tv{ .tv_sec = 5, .tv_usec = 68000 };
	sock_timeval new_tv{ .tv_sec = 0x1FFFFFFFFULL, .tv_usec = 95522};
}

void set_socklen(socklen_t val) {
#ifdef COSMOS_X86_64
	if (test_32bit_cross_abi) {
		*testvalues::socklen32 = val;
	}
#endif
	testvalues::socklen = val;
}

socklen_t* get_socklen_ptr() {
#ifdef COSMOS_X86_64
	if (test_32bit_cross_abi) {
		return testvalues::socklen32;
	}
#endif
	return &testvalues::socklen;
}

socklen_t get_socklen() {
	return *get_socklen_ptr();
}

void check_socket_entry(const clues::SocketSystemCall &sc) {
	VERIFY(sc.domain.domain() == clues::item::SocketDomain::INET6);
	using SocketType = clues::item::SocketType;
	VERIFY(sc.type.type() == SocketType::STREAM);
	const auto flags = sc.type.flags();
	VERIFY(flags[SocketType::NONBLOCK]);
	VERIFY(!flags[SocketType::CLOEXEC]);
	VERIFY(sc.prot.raw() != 0);
	VERIFY(std::holds_alternative<clues::item::SocketProtocol::IPProtocol>(sc.prot.prot()));
}

void check_socketpair_entry(const clues::SocketPairSystemCall &sc) {
	VERIFY(sc.domain.domain() == clues::item::SocketDomain::UNIX);
	using SocketType = clues::item::SocketType;
	VERIFY(sc.type.type() == SocketType::DGRAM);
	const auto flags = sc.type.flags();
	VERIFY(!flags[SocketType::NONBLOCK]);
	VERIFY(flags[SocketType::CLOEXEC]);
	VERIFY(sc.prot.raw() == 0);
}

void check_bind_entry(const clues::BindSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.addrlen.value() > 2);
	const auto &addr = sc.addr;
	VERIFY(addr.valid());
	VERIFY(addr.domain() == clues::item::SocketDomain::UNIX);
	const auto uaddr = std::get<cosmos::UnixAddress>(*addr.addr());
	VERIFY(uaddr.isAbstract());
	VERIFY(uaddr.getPath() == "clues-test");
}

void check_connect_entry(const clues::ConnectSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.addrlen.value() == sizeof(sockaddr_in));
	const auto &addr = sc.addr;
	VERIFY(addr.valid());
	VERIFY(addr.domain() == clues::item::SocketDomain::INET);
	const auto ip4 = std::get<cosmos::IP4Address>(*addr.addr());
	VERIFY(ip4.addr().toHost() == INADDR_LOOPBACK);
	VERIFY(ip4.port().toHost() == 1234);
}

void check_recv_entry(const clues::RecvSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == SECOND_FD);
	VERIFY(sc.buf.availableBytes() == 0);
	VERIFY(sc.count.value() == 128);
	const auto flags = sc.flags.flags();
	VERIFY(flags.count() == 1);
	VERIFY(flags[clues::item::SendRecvFlags::NO_SIGNAL]);
}

void check_recv_exit(const clues::RecvSystemCall &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.buf.availableBytes() == 8);
	VERIFY(std::string_view{(const char*)sc.buf.data().data(), sc.buf.data().size()}
			== "testdata");
}

void check_send_entry(const clues::SendSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.buf.availableBytes() == 8);
	const auto flags = sc.flags.flags();
	VERIFY(flags.count() == 1);
	VERIFY(flags[clues::item::SendRecvFlags::NO_SIGNAL]);
	VERIFY(std::string_view{(const char*)sc.buf.data().data(), sc.buf.data().size()}
			== "testdata");
}

void check_sendto_entry(const clues::SendToSystemCall &sc) {
	check_send_entry(sc);
	VERIFY(sc.addr.valid());
	const auto addr = std::get<cosmos::UnixAddress>(*sc.addr.addr());
	VERIFY(addr.getPath() == "recv");
}

void check_send_exit(const clues::SendSystemCall &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.written.value() == 8);
}

void check_recvfrom_exit(const clues::RecvFromSystemCall &sc) {
	check_recv_exit(sc);
	VERIFY(sc.addr.valid());
	const auto addr = std::get<cosmos::UnixAddress>(*sc.addr.addr());
	VERIFY(addr.getPath() == "send");
}

size_t setup_unixaddr(sockaddr_un &unix) {
	memset(&unix, 0, sizeof(unix));
	unix.sun_family = AF_UNIX;
	memcpy(unix.sun_path,
			UNIX_PATH.data(), UNIX_PATH.size());
	return sizeof(unix.sun_family) + UNIX_PATH.size();
}

/* performs 3 system calls until the `cb` is executed */
void do_send_unix(SocketPairCB cb) {
	int socks[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, socks) < 0) {
		return;
	}

	sockaddr_un unix;
	unix.sun_family = AF_UNIX;
	memcpy(unix.sun_path, UNIX_SENDER.data(), UNIX_SENDER.size());
	if (bind(socks[0], (sockaddr*)&unix, 2 + UNIX_SENDER.size()) < 0) {
		return;
	}

	memcpy(unix.sun_path, UNIX_RECEIVER.data(), UNIX_RECEIVER.size());
	if (bind(socks[1], (sockaddr*)&unix, 2 + UNIX_RECEIVER.size()) < 0) {
		return;
	}

	cb(socks[0], socks[1]);
}

void verify_unix_msg_header(const cosmos::ReceiveMessageHeader &header, bool is_recv) {
	size_t count = 0;
	for (const auto &cmsg: header) {
		cosmos::UnixRightsMessage rights;
		VERIFY(rights.matches(cmsg));
		rights.deserialize(cmsg);
		VERIFY(rights.numFDs() == 2);
		cosmos::UnixRightsMessage::FileNumVector fds;
		rights.takeFDs(fds);

		if (is_recv) {
			VERIFY(fds[0] == THIRD_FD);
			VERIFY(fds[1] == cosmos::FileNum{cosmos::to_integral(THIRD_FD) + 1});
		} else {
			VERIFY(fds[0] == cosmos::FileNum::STDIN);
			VERIFY(fds[1] == cosmos::FileNum::STDOUT);
		}
		count++;
	}
	VERIFY(count == 1);
}

void check_sendmsg_entry(const clues::SendMsgSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.flags.flags() == clues::item::SendRecvFlags::MessageFlag::CONFIRM);
	const auto &msg = sc.msg;
	VERIFY(msg.header() != std::nullopt);
	VERIFY(msg.ioVector().size() == 1);
	VERIFY(msg.ioVector()[0].len == 1);
	VERIFY(msg.ioVector()[0].filled == 1);
	VERIFY(msg.controlData().size() > 0);
	verify_unix_msg_header(*msg.header(), false);
}

void check_sendmsg_exit(const clues::SendMsgSystemCall &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.written.value() == 1);
}

void check_recvmsg_entry(const clues::RecvMsgSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == SECOND_FD);
	VERIFY(sc.flags.flags() == clues::item::SendRecvFlags::MessageFlag::CLOEXEC);
	const auto &msg = sc.msg;
	VERIFY(msg.ioVector().size() == 1);
	VERIFY(msg.ioVector()[0].len == 1);
	VERIFY(msg.ioVector()[0].filled == 0);
	VERIFY(msg.controlData().empty());
	VERIFY(msg.header() == std::nullopt);
}

void check_recvmsg_exit(const clues::RecvMsgSystemCall &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.read.value() == 1);
	const auto &msg = sc.msg;
	VERIFY(msg.header() != std::nullopt);
	VERIFY(msg.ioVector().size() == 1);
	VERIFY(msg.ioVector()[0].len == 1);
	VERIFY(msg.ioVector()[0].filled == 1);
	VERIFY(msg.ioVector()[0].data[0] == std::byte{77});
	verify_unix_msg_header(*msg.header(), true);
}

void check_send_multi_entry(const clues::SendMMsgSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.num_msgs.value() == NUM_MULTI_MSGS);
	VERIFY(sc.flags.flags() == clues::item::SendRecvFlags::MessageFlag::CONFIRM);
	const auto &headers = sc.msgvec.headers();
	VERIFY(headers.size() == 2);
	bool first = true;
	for (const auto &hdr: headers) {
		VERIFY(!hdr.bytesSent());

		const auto &iovec = hdr.ioVector();
			VERIFY(iovec.size() == 1);

		if (first) {
			VERIFY(iovec[0].data == std::vector<std::byte>{{std::byte{99}, std::byte{88}, std::byte{77}}});
		} else {
			VERIFY(iovec[0].data == std::vector<std::byte>{{std::byte{11}, std::byte{22}, std::byte{33}, std::byte{44}}});
		}

		first = false;
	}
}

void check_send_multi_exit(const clues::SendMMsgSystemCall &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.num_updated.value() == 2);

	const auto &headers = sc.msgvec.headers();
	bool first = true;
	for (const auto &hdr: headers) {
		VERIFY(*hdr.bytesSent() == (first ? 3 : 4));
		first = false;
	}
}

void check_recv_multi_entry(const clues::RecvMMsgSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == SECOND_FD);
	VERIFY(sc.flags.flags() == clues::item::SendRecvFlags::MessageFlag::CLOEXEC);
	VERIFY(sc.num_msgs.value() == NUM_MULTI_MSGS);

	const auto &ts = *sc.timeout.spec();
	VERIFY(ts.tv_sec == 47);
	VERIFY(ts.tv_nsec == 64);

	const auto &headers = sc.msgvec.headers();
	VERIFY(headers.size() == NUM_MULTI_MSGS);

	const auto &msg1 = headers[0];
	VERIFY(!msg1.bytesReceived());
	const auto &msg2 = headers[1];
	VERIFY(!msg2.bytesReceived());
}

void check_recv_multi_exit(const clues::RecvMMsgSystemCall &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.flags.flags() == clues::item::SendRecvFlags::MessageFlag::CLOEXEC);
	VERIFY(sc.num_msgs.value() == 2);

	const auto &ts = *sc.timeout.remaining();
	VERIFY(ts.tv_sec <= 47);

	const auto &headers = sc.msgvec.headers();
	VERIFY(headers.size() == 2);

	const auto &msg1 = headers[0];
	VERIFY(*msg1.bytesReceived() == 3);
	const auto &vec1 = msg1.ioVector();
	VERIFY(vec1.size() == 1);
	VERIFY(vec1[0].data == std::vector<std::byte>{{std::byte{99}, std::byte{88}, std::byte{77}}});
	const auto &msg2 = headers[1];
	VERIFY(*msg2.bytesReceived() == 4);
	const auto &vec2 = msg2.ioVector();
	VERIFY(vec2.size() == 1);
	VERIFY(vec2[0].data == std::vector<std::byte>{{std::byte{11}, std::byte{22}, std::byte{33}, std::byte{44}}});
}

size_t get_timeval_size() {
	return test_32bit_cross_abi ? sizeof(clues::timeval32) : sizeof(canon_timeval);
}

#ifdef COSMOS_X86_64
clues::timeval32* get_tv32_rcvtimeo_old() {
	auto tv32 = alloc_struct32<clues::timeval32>();
	tv32->tv_sec = (int)testvalues::old_tv.tv_sec;
	tv32->tv_usec = (int)testvalues::old_tv.tv_usec;
	return tv32;
}

sock_timeval* get_tv32_rcvtimeo_new() {
	auto tv32 = alloc_struct32<sock_timeval>();
	*tv32 = testvalues::new_tv;
	return tv32;
}
#endif

template <typename SC>
void verify_rcvtimeo_old(const SC &sc) {
	VERIFY(sc.optval.val() != std::nullopt);
	const auto &tv = *sc.optval.val();
	VERIFY(tv.tv_sec == testvalues::old_tv.tv_sec);
	VERIFY(tv.tv_usec == testvalues::old_tv.tv_usec);
}

template <typename SC>
void verify_rcvtimeo_new(const SC &sc) {
	VERIFY(sc.optval.data() != std::nullopt);
	const auto &tv = *sc.optval.data();
	VERIFY(tv.tv_sec == testvalues::new_tv.tv_sec);
	/* the kernel slightly changes the sub-second value based on its
	 * internal representation, thus be tolerant about what we get back
	 * here */
	VERIFY(std::abs(tv.tv_usec - testvalues::new_tv.tv_usec) < 500);
}

template <bool USE_SOCKETCALL>
void send_fds(int sock) {
	struct msghdr msg;
	cosmos::zero_object(msg);
	struct iovec vec;
	char data = 77;
	vec.iov_base = &data;
	vec.iov_len = sizeof(char);
	int fds[2] = {STDIN_FILENO, STDOUT_FILENO};

	union {
		char buf[CMSG_SPACE(sizeof(fds))];
		struct cmsghdr align;
	} u;

	msg.msg_iov = &vec;
	msg.msg_iovlen = 1;
	msg.msg_control = u.buf;
	msg.msg_controllen = sizeof(u.buf);

	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(fds));
	memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

	int sent;

	/* this returns only the amount of playoad data in msg_iov */
	if constexpr (USE_SOCKETCALL) {
#ifdef COSMOS_I386
		sent = socketcall(SYS_SENDMSG, sock, &msg, MSG_CONFIRM);
#endif
	} else {
		sent = syscall(SYS_sendmsg, sock, &msg, MSG_CONFIRM);
	}

	if (sent < 0) {
		std::cerr << "failed to sendmsg(): " << strerror(errno) << "\n";
	} else if (static_cast<size_t>(sent) != sizeof(data)) {
		std::cerr << "failed to send full message: " << sent << " vs. " << sizeof(data) << "\n";
		exit(1);
	}
}

template <bool USE_SOCKETCALL>
void recv_fds(int sock) {
	struct msghdr msg;
	cosmos::zero_object(msg);
	struct iovec vec;
	char data;
	vec.iov_base = &data;
	vec.iov_len = sizeof(char);
	char ancillary[RECV_BUF_LEN];

	msg.msg_iov = &vec;
	msg.msg_iovlen = 1;
	msg.msg_control = ancillary;
	msg.msg_controllen = sizeof(ancillary);

	int received;

	if constexpr (USE_SOCKETCALL) {
#ifdef COSMOS_I386
		received = socketcall(SYS_RECVMSG, sock, &msg, MSG_CMSG_CLOEXEC);
#endif
	} else {
		received = syscall(SYS_recvmsg, sock, &msg, MSG_CMSG_CLOEXEC);
	}

	if (received != sizeof(char)) {
		std::cerr << "received unexpected byte count: " << received << "\n";
		exit(1);
	}

	for (auto cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		const auto fd_len = cmsg->cmsg_len - CMSG_LEN(0);

		std::vector<int> fds(fd_len / sizeof(int));
		memcpy(fds.data(), CMSG_DATA(cmsg), fd_len);

		for (auto fd: fds) {
			close(fd);
		}
	}
}

#ifdef TEST_I386_EMU

template <bool USE_SOCKETCALL>
void send_multi32(int sock) {
	auto mhdr = alloc_abi<clues::mmsghdr32*>(sizeof(clues::mmsghdr32) * NUM_MULTI_MSGS);
	cosmos::zero_object(*mhdr);
	auto vec1 = alloc_struct_abi<clues::iovec32>();
	auto vec2 = alloc_struct_abi<clues::iovec32>();

	constexpr auto DATA1_LEN = 3;
	char *data1 = alloc_abi<char*>(DATA1_LEN);
	data1[0] = 99;
	data1[1] = 88;
	data1[2] = 77;
	vec1->iov_base = to_compat_ptr(data1);
	vec1->iov_len = DATA1_LEN;

	constexpr auto DATA2_LEN = 4;
	char *data2 = alloc_abi<char*>(DATA2_LEN);
	data2[0] = 11;
	data2[1] = 22;
	data2[2] = 33;
	data2[3] = 44;
	vec2->iov_base = to_compat_ptr(data2);
	vec2->iov_len = DATA2_LEN;

	mhdr[0].msg_hdr.msg_iov = to_compat_ptr(vec1);
	mhdr[0].msg_hdr.msg_iovlen = 1;

	mhdr[1].msg_hdr.msg_iov = to_compat_ptr(vec2);
	mhdr[1].msg_hdr.msg_iovlen = 1;

	int sent;

	/* this returns only the amount of playoad data in msg_iov */
	if constexpr (USE_SOCKETCALL) {
		sent = socketcall32(SYS_SENDMMSG, sock, mhdr, NUM_MULTI_MSGS, MSG_CONFIRM);
	} else {
		sent = syscall32(SyscallNr32::SENDMMSG, sock, mhdr, NUM_MULTI_MSGS, MSG_CONFIRM);
	}

	if (sent < 0) {
		std::cerr << "failed to sendmmsg32(): " << strerror(errno) << "\n";
	} else if (static_cast<size_t>(sent) != NUM_MULTI_MSGS) {
		std::cerr << "failed to send full message: " << sent << " vs. " << sizeof(data1) + sizeof(data2) << "\n";
		exit(1);
	}

}

template <bool USE_SOCKETCALL>
void recv_multi32(int sock) {
	auto mhdr = alloc_abi<clues::mmsghdr32*>(sizeof(clues::mmsghdr32) * NUM_MULTI_MSGS);
	cosmos::zero_object(*mhdr);

	auto vec1 = alloc_struct_abi<clues::iovec32>();
	auto vec2 = alloc_struct_abi<clues::iovec32>();

	char *data1 = alloc_abi<char*>(RECV_BUF_LEN);
	char *data2 = alloc_abi<char*>(RECV_BUF_LEN);

	vec1->iov_base = to_compat_ptr(data1);
	vec1->iov_len = RECV_BUF_LEN;
	vec2->iov_base = to_compat_ptr(data2);
	vec2->iov_len = RECV_BUF_LEN;

	mhdr[0].msg_hdr.msg_iov = to_compat_ptr(vec1);
	mhdr[0].msg_hdr.msg_iovlen = 1;
	mhdr[1].msg_hdr.msg_iov = to_compat_ptr(vec2);
	mhdr[1].msg_hdr.msg_iovlen = 1;

	int received;
	auto ts = alloc_struct_abi<clues::timespec32>();
	ts->tv_sec = 47;
	ts->tv_nsec = 64;

	if constexpr (USE_SOCKETCALL) {
		received = socketcall32(SYS_RECVMMSG, sock, mhdr, NUM_MULTI_MSGS, MSG_CMSG_CLOEXEC, ts);
	} else {
		received = syscall32(SyscallNr32::RECVMMSG, sock, mhdr, NUM_MULTI_MSGS, MSG_CMSG_CLOEXEC, ts);
	}

	if (received < 0) {
		std::cerr << "recvmmsg32() failed: " << strerror(errno) << "\n";
	} else if (received != NUM_MULTI_MSGS) {
		std::cerr << "received unexpected byte count: " << received << "\n";
		exit(1);
	}

}

/* variant for 32-bit cross ABI tracing. Differences in data structures and
 * memory management are too big to keep common code around :-/ */
template <bool USE_SOCKETCALL>
void send_fds32(int sock) {
	auto msg = alloc_struct_abi<clues::msghdr32>();
	cosmos::zero_object(*msg);
	auto vec = alloc_struct_abi<clues::iovec32>();
	auto data = alloc_abi<char*>(1);
	*data = 77;
	vec->iov_base = to_compat_ptr(data);
	vec->iov_len = sizeof(char);
	int fds[2] = {STDIN_FILENO, STDOUT_FILENO};

	union ControlBuf {
		char buf[CMSG_SPACE(sizeof(fds))];
		clues::cmsghdr32 align;
	};

	auto control = alloc_struct_abi<ControlBuf>();

	/*
	 * we cannot use the CMSG_ macros for cross-abi system calls due to
	 * differences in padding. Use the hard coded pre-computed value of 20
	 * here for simplicity.
	 */

	msg->msg_iov = to_compat_ptr(vec);
	msg->msg_iovlen = 1;
	msg->msg_control = to_compat_ptr(control);
	msg->msg_controllen = 20;

	clues::cmsghdr32 *cmsg = &control->align;
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = 20;
	memcpy((char*)cmsg + sizeof(*cmsg), fds, sizeof(fds));

	int sent;

	/* this returns only the amount of playoad data in msg_iov */
	if constexpr (USE_SOCKETCALL) {
		sent = socketcall32(SYS_SENDMSG, sock, msg, MSG_CONFIRM);
	} else {
		sent = syscall32(SyscallNr32::SENDMSG, sock, msg, MSG_CONFIRM);
	}

	constexpr auto PAYLOAD_LEN = sizeof(*data);

	if (sent < 0) {
		std::cerr << "failed to sendmsg: " << strerror(errno) << "\n";
		exit(1);
	} else if (static_cast<size_t>(sent) != PAYLOAD_LEN) {
		std::cerr << "failed to send full message: " << sent << " vs. " << PAYLOAD_LEN << "\n";
		exit(1);
	}
}

template <bool USE_SOCKETCALL>
void recv_fds32(int sock) {
	auto msg = alloc_struct_abi<clues::msghdr32>();
	cosmos::zero_object(*msg);
	auto vec = alloc_struct_abi<clues::iovec32>();
	auto data = alloc_abi<char*>(1);
	*data = 77;
	vec->iov_base = to_compat_ptr(data);
	vec->iov_len = sizeof(char);
	auto control = alloc_abi<char*>(RECV_BUF_LEN);

	msg->msg_iov = to_compat_ptr(vec);
	msg->msg_iovlen = 1;
	msg->msg_control = to_compat_ptr(control);
	msg->msg_controllen = RECV_BUF_LEN;

	int received;

	if constexpr (USE_SOCKETCALL) {
		received = socketcall32(SYS_RECVMSG, sock, msg, MSG_CMSG_CLOEXEC);
	} else {
		received = syscall32(SyscallNr32::RECVMSG, sock, msg, MSG_CMSG_CLOEXEC);
	}

	if (received != sizeof(char)) {
		std::cerr << "received unexpected byte count: " << received << "\n";
		exit(1);
	}
}

#endif // TEST_I386_EMU

template <bool USE_SOCKETCALL>
void send_multi(int sock) {
	struct mmsghdr mhdr[NUM_MULTI_MSGS];
	cosmos::zero_object(mhdr);
	struct iovec vec1, vec2;

	char data1[] = {99, 88, 77};
	vec1.iov_base = data1;
	vec1.iov_len = sizeof(data1);

	char data2[] = {11, 22, 33, 44};
	vec2.iov_base = data2;
	vec2.iov_len = sizeof(data2);

	mhdr[0].msg_hdr.msg_iov = &vec1;
	mhdr[0].msg_hdr.msg_iovlen = 1;

	mhdr[1].msg_hdr.msg_iov = &vec2;
	mhdr[1].msg_hdr.msg_iovlen = 1;

	int sent;

	/* this returns only the amount of playoad data in msg_iov */
	if constexpr (USE_SOCKETCALL) {
#ifdef COSMOS_I386
		sent = socketcall(SYS_SENDMMSG, sock, &mhdr, NUM_MULTI_MSGS, MSG_CONFIRM);
#endif
	} else {
		sent = syscall(SYS_sendmmsg, sock, &mhdr, NUM_MULTI_MSGS, MSG_CONFIRM);
	}

	if (sent < 0) {
		std::cerr << "failed to sendmmsg(): " << strerror(errno) << "\n";
	} else if (static_cast<size_t>(sent) != NUM_MULTI_MSGS) {
		std::cerr << "failed to send full message: " << sent << " vs. " << sizeof(data1) + sizeof(data2) << "\n";
		exit(1);
	}
}

template <bool USE_SOCKETCALL>
void recv_multi(int sock) {
	struct mmsghdr mhdr[NUM_MULTI_MSGS];
	cosmos::zero_object(mhdr);

	struct iovec vec1, vec2;

	char data1[128];
	char data2[128];

	vec1.iov_base = data1;
	vec1.iov_len = sizeof(data1);
	vec2.iov_base = data2;
	vec2.iov_len = sizeof(data2);

	mhdr[0].msg_hdr.msg_iov = &vec1;
	mhdr[0].msg_hdr.msg_iovlen = 1;
	mhdr[1].msg_hdr.msg_iov = &vec2;
	mhdr[1].msg_hdr.msg_iovlen = 1;

	int received;
	canon_timespec ts;
	ts.tv_sec = 47;
	ts.tv_nsec = 64;

	if constexpr (USE_SOCKETCALL) {
#ifdef COSMOS_I386
		received = socketcall(SYS_RECVMMSG, sock, &mhdr, NUM_MULTI_MSGS, MSG_CMSG_CLOEXEC, &ts);
#endif
	} else {
		received = syscall(SYS_recvmmsg, sock, &mhdr, NUM_MULTI_MSGS, MSG_CMSG_CLOEXEC, &ts);
	}

	if (received < 0) {
		std::cerr << "recvmmsg() failed: " << strerror(errno) << "\n";
	} else if (received != NUM_MULTI_MSGS) {
		std::cerr << "received unexpected byte count: " << received << "\n";
		exit(1);
	}
}

/* performs 4 system calls, sends 8 byte of data, binds to '\0send'  */
void do_receive_unix(SocketCB cb) {
	do_send_unix([cb](int send_sock, int recv_sock) {
		syscall(SYS_sendto, send_sock, SEND_DATA.data(), SEND_DATA.size(),
				MSG_NOSIGNAL, nullptr, 0);

		cb(recv_sock);
	});
}

/*
 * overload of the libc wrappers to force use of getsockopt()/setsockopt()
 * instead of socketcall on I386.
 */
int getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
	return ::syscall(SYS_getsockopt, sockfd, level, optname, optval, optlen);
}

int setsockopt(int sockfd, int level, int optname, void *optval, socklen_t optlen) {
	return ::syscall(SYS_setsockopt, sockfd, level, optname, optval, optlen);
}

void accept_conn(SocketCB cb) {
	int sock = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in ip4;
	ip4.sin_family = AF_INET;
	ip4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ip4.sin_port = 0;
	set_socklen(sizeof(ip4));

	if (bind(sock, (sockaddr*)&ip4, sizeof(ip4)) == 0) {
		listen(sock, 15);
		syscall(SYS_getsockname, sock, (sockaddr*)&ip4, get_socklen_ptr());
	}

	int client = socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0);
	if (connect(client, (sockaddr*)&ip4, sizeof(ip4)) < 0) {
		cb(sock);
	}
}

void check_accept_entry(const clues::AcceptSystemCall &sc) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
}

void check_accept_exit(const clues::AcceptSystemCall &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.new_fd.fd() == THIRD_FD);
	VERIFY(*sc.addrlen.available() == *sc.addrlen.filled());
	VERIFY(sc.addr.domain() == clues::item::SocketDomain::Domain::INET);
	VERIFY(sc.addr.domain() == clues::item::SocketDomain::Domain::INET);
	VERIFY(sc.addr.addr().has_value());
	VERIFY(std::holds_alternative<cosmos::IP4Address>(*sc.addr.addr()));
}

template <typename SC>
void check_getaddr_entry(const SC &sc, socklen_t addrlen) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.addrlen.available() == addrlen);
	VERIFY(!sc.addr.addr());
}

template <typename SC>
void check_getaddr_exit(const SC &sc) {
	VERIFY(sc.hasResultValue());
	VERIFY(sc.addr.addr());
}

void verify_getsockopt(const clues::GetSockOptSystemCall &sc, int level, int optname, socklen_t len) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.level.level() == clues::item::SockOptLevel::Level{level});
	VERIFY(sc.name.valueAs<int>() == optname);
	VERIFY(sc.optlen.value() == len);
}

void verify_setsockopt(const clues::SetSockOptSystemCall &sc, int level, int optname, socklen_t len) {
	VERIFY(sc.sockfd.fd() == FIRST_FD);
	VERIFY(sc.level.level() == clues::item::SockOptLevel::Level{level});
	VERIFY(sc.name.valueAs<int>() == optname);
	VERIFY(sc.optlen.value() == (int)len);
}

int sockopt_attach_filter(const bool use_socketcall = false) {
	int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	struct sock_fprog fprog;
	fprog.len = 1;
	fprog.filter = &testvalues::FILTER;

	/*
	 * note that attaching a filter is not allowed on TCP (SOCK_STREAM)
	 * sockets without CAP_NET_ADMIN.
	 */
	if (use_socketcall) {
#ifdef COSMOS_I386
		socketcall(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));
#endif
	} else {
		setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));
	}

	return s;
}

#ifdef COSMOS_X86_64
int sockopt_attach_filter32(const bool use_socketcall = false) {
	int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	auto fprog = alloc_struct32<clues::sock_fprog32>();
	auto filter = alloc_struct32<struct sock_filter>();
	fprog->len = 1;
	fprog->filter = to_compat_ptr(filter);
	std::memcpy(filter, &testvalues::FILTER, sizeof(*filter));

	if (use_socketcall) {
		socketcall32(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_ATTACH_FILTER,
				fprog, sizeof(*fprog));
	} else {
		syscall32(SyscallNr32::SETSOCKOPT, s, SOL_SOCKET, SO_ATTACH_FILTER,
				fprog, sizeof(*fprog));
	}

	return s;
}
#endif

template <typename SC>
void sockopt_verify_filter(const SC &sc) {
	VERIFY(sc.optval.prog() != nullptr);
	VERIFY(sc.optval.prog()->len == 1);
	VERIFY(sc.optval.filters().size() == 1);
	VERIFY(std::memcmp(&sc.optval.filters()[0],
				&testvalues::FILTER, sizeof(testvalues::FILTER)) == 0);
}

void sockopt_get_filter(int s, const bool use_socketcall = false) {
	struct sock_filter filter;
	set_socklen(1);

	if (use_socketcall) {
#ifdef COSMOS_I386
		socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_GET_FILTER, &filter, get_socklen_ptr());
#endif
	} else {
		getsockopt(s, SOL_SOCKET, SO_GET_FILTER, (void*)&filter, get_socklen_ptr());
	}
}

#ifdef COSMOS_X86_64
void sockopt_get_filter32(int s, const bool use_socketcall = false) {
	auto filter = alloc_struct32<struct sock_filter>();
	set_socklen(1);

	if (use_socketcall) {
		socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_GET_FILTER, filter, get_socklen_ptr());
	} else {
		syscall32(SyscallNr32::GETSOCKOPT, s, SOL_SOCKET, SO_GET_FILTER, filter, get_socklen_ptr());
	}
}
#endif

void sockopt_verify_unfilled_filter(const clues::GetFilterSockOptSystemCall &sc) {
	VERIFY(sc.optval.prog() != nullptr);
	VERIFY(sc.optval.filters().size() == 0);
}

void sockopt_verify_linger(const clues::item::LingerSockOptBase &opt) {
	VERIFY(opt.linger());
	const auto& ling = *opt.linger();
	VERIFY(ling.isEnabled() == true);
	VERIFY(ling.time() == std::chrono::seconds{testvalues::LINGER.l_linger});
}

void sockopt_verify_peercreds(const Tracee &tracee, const clues::item::GetPeerCredSockOpt &opt) {
	VERIFY(opt.data() != std::nullopt);
	const auto creds = *opt.data();
	VERIFY(creds.processID() == tracee.pid());
	VERIFY(creds.userID() == cosmos::proc::get_effective_user_id());
	VERIFY(creds.groupID() == cosmos::proc::get_effective_group_id());
}

void with_socketpair(const int family, const int type, std::function<void(int socks[2])> cb) {
	int socks[2];
	if (socketpair(family, type, 0, socks) < 0) {
		return;
	}

	cb(socks);

	close(socks[0]);
	close(socks[1]);
}

const std::vector<TestSpecPtr> TESTS{
	make_spec<clues::SocketSystemCall>(SystemCallNr::SOCKET, Invokers{
			[]() {
				syscall(SYS_socket, AF_INET6, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP);
			},
			I386_CROSS_ABI(([]() {
				syscall32(SyscallNr32::SOCKET, AF_INET6, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_socket_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(!sc.hasErrorCode());
		})
	),
	make_spec<clues::SocketCall_Socket>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				socketcall(SYS_SOCKET, AF_INET6, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP);
			}))
			I386_CROSS_ABI(([]() {
				socketcall32(SYS_SOCKET, AF_INET6, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_socket_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(!sc.hasErrorCode());
		}),
		"socket()"
	),
	make_spec<clues::SocketPairSystemCall>(SystemCallNr::SOCKETPAIR, Invokers{
			[]() {
				int sv[2];
				syscall(SYS_socketpair, AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0, sv);
			},
			I386_CROSS_ABI(([]() {
				auto sv = alloc32<int*>(sizeof(int) * 2);
				syscall32(SyscallNr32::SOCKETPAIR, AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0, sv);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_socketpair_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			auto pair = sc.pair.pair();
			VERIFY(pair[0] == FIRST_FD);
			VERIFY(pair[1] == SECOND_FD);
		})
	),
	make_spec<clues::SocketCall_SocketPair>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int sv[2];
				socketcall(SYS_SOCKETPAIR, AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0, sv);
			}))
			I386_CROSS_ABI(([]() {
				auto sv = alloc32<int*>(sizeof(int) * 2);
				socketcall32(SYS_SOCKETPAIR, AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0, sv);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_socketpair_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			auto pair = sc.pair.pair();
			VERIFY(pair[0] == FIRST_FD);
			VERIFY(pair[1] == SECOND_FD);
		}),
		"socketpair()"
	),
	make_spec<clues::BindSystemCall>(SystemCallNr::BIND, Invokers{
			[]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				if (syscall(SYS_bind, sock,
					(struct sockaddr*)&unix, addrlen) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				auto unix = alloc_struct32<sockaddr_un>();
				const auto addrlen = setup_unixaddr(*unix);
				syscall32(SyscallNr32::BIND,
						sock, unix, addrlen);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_bind_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::SocketCall_Bind>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				struct sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				socketcall(SYS_BIND, sock, &unix, addrlen);
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				auto unix = alloc_struct32<struct sockaddr_un>();
				const auto addrlen = setup_unixaddr(*unix);
				socketcall32(SYS_BIND, sock, unix, addrlen);
			}), IgnoreCalls{3})
		}, on_entry([](Tracee &, const auto &sc) {
			check_bind_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"bind()"
	),
	make_spec<clues::ConnectSystemCall>(SystemCallNr::CONNECT, Invokers{
			[]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				sockaddr_in ip4;
				ip4.sin_family = AF_INET;
				ip4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
				ip4.sin_port = htons(1234);
				if (syscall(SYS_connect, sock,
					(struct sockaddr*)&ip4, sizeof(ip4)) < 0) {

				}
			},
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				auto ip4 = alloc_struct32<sockaddr_in>();
				ip4->sin_family = AF_INET;
				ip4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
				ip4->sin_port = htons(1234);
				syscall32(SyscallNr32::CONNECT, sock, ip4,
						sizeof(*ip4));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_connect_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::SocketCall_Connect>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				sockaddr_in ip4;
				ip4.sin_family = AF_INET;
				ip4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
				ip4.sin_port = htons(1234);
				socketcall(SYS_CONNECT, sock, &ip4, sizeof(ip4));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				auto ip4 = alloc_struct32<sockaddr_in>();
				ip4->sin_family = AF_INET;
				ip4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
				ip4->sin_port = htons(1234);
				socketcall32(SYS_CONNECT, sock, ip4, sizeof(*ip4));
			}), IgnoreCalls{3})
		}, on_entry([](Tracee &, const auto &sc) {
			check_connect_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			sc.hasResultValue();
		}),
		"connect()"
	),
	make_spec<clues::ListenSystemCall>(SystemCallNr::LISTEN, Invokers{
			[]() {
				int sock = socket(AF_UNIX, SOCK_STREAM, 0);
				sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				if (bind(sock, (sockaddr*)&unix, addrlen) == 0) {
					syscall(SYS_listen, sock, 15);
				}
			},
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_UNIX, SOCK_STREAM, 0);
				sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				if (bind(sock, (sockaddr*)&unix, addrlen) == 0) {
					syscall32(SyscallNr32::LISTEN, sock, 15);
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.sockfd.fd() == FIRST_FD);
			VERIFY(sc.backlog.value() == 15);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::SocketCall_Listen>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int sock = socket(AF_UNIX, SOCK_STREAM, 0);
				sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				bind(sock, (sockaddr*)&unix, addrlen);
				socketcall(SYS_LISTEN, sock, 15);
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_UNIX, SOCK_STREAM, 0);
				sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				if (bind(sock, (sockaddr*)&unix, addrlen) < 0) {

				}
				socketcall32(SYS_LISTEN, sock, 15);
			}), IgnoreCalls{3})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.sockfd.fd() == FIRST_FD);
			VERIFY(sc.backlog.value() == 15);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"listen()"
	),
	make_spec<clues::AcceptSystemCall>(SystemCallNr::ACCEPT, Invokers{
			/* ACCEPT does not exist on I386, only ACCEPT4 */
			ABI64_ONLY(([]() {
				accept_conn([](int sock) {
					struct sockaddr_in addr;
					set_socklen(sizeof(addr));
					syscall(SYS_accept, sock,
							(sockaddr*)&addr, get_socklen_ptr());
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_accept_entry(sc);
			VERIFY(sc.flags.flags().none());
		}), on_exit([](Tracee &, const auto &sc) {
			check_accept_exit(sc);
		})
	),
	make_spec<clues::AcceptSystemCall>(SystemCallNr::ACCEPT4, Invokers{
			[]() {
				accept_conn([](int sock) {
					struct sockaddr_in addr;
					set_socklen(sizeof(addr));
					syscall(SYS_accept4, sock,
							(sockaddr*)&addr, get_socklen_ptr(),
							SOCK_CLOEXEC);
				});
			},
			I386_CROSS_ABI(([]() {
				accept_conn([](int sock) {
					auto addr = alloc_struct32<sockaddr_in>();
					set_socklen(sizeof(*addr));
					syscall32(SyscallNr32::ACCEPT4, sock, addr,
							get_socklen_ptr(), SOCK_CLOEXEC);
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_accept_entry(sc);
			const auto flags = sc.flags.flags();
			VERIFY(flags.count() == 1);
			VERIFY(flags[clues::item::AcceptFlags::Flag::CLOEXEC]);
		}), on_exit([](Tracee &, const auto &sc) {
			check_accept_exit(sc);
		})
	),
	make_spec<clues::SocketCall_Accept>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				accept_conn([](int sock) {
					struct sockaddr_in addr;
					set_socklen(sizeof(addr));
					socketcall(SYS_ACCEPT, sock, &addr, get_socklen_ptr());
				});
			}), IgnoreCalls{6})
			I386_CROSS_ABI(([]() {
				accept_conn([](int sock) {
					auto addr = alloc_struct32<sockaddr_in>();
					set_socklen(sizeof(*addr));
					socketcall32(SYS_ACCEPT, sock, addr, get_socklen_ptr());
				});
			}), IgnoreCalls{8})
		}, on_entry([](Tracee &, const auto &sc) {
			check_accept_entry(sc);
			VERIFY(sc.flags.flags().none());
		}), on_exit([](Tracee &, const auto &sc) {
			check_accept_exit(sc);
		}),
		"accept()"
	),
	make_spec<clues::SocketCall_Accept>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				accept_conn([](int sock) {
					struct sockaddr_in addr;
					set_socklen(sizeof(addr));
					socketcall(SYS_ACCEPT4, sock, &addr,
							get_socklen_ptr(), SOCK_CLOEXEC);
				});
			}), IgnoreCalls{6})
			I386_CROSS_ABI(([]() {
				accept_conn([](int sock) {
					auto addr = alloc_struct32<sockaddr_in>();
					set_socklen(sizeof(*addr));
					socketcall32(SYS_ACCEPT4, sock, addr,
							get_socklen_ptr(), SOCK_CLOEXEC);
				});
			}), IgnoreCalls{8})
		}, on_entry([](Tracee &, const auto &sc) {
			check_accept_entry(sc);
			const auto flags = sc.flags.flags();
			VERIFY(flags.count() == 1);
			VERIFY(flags[clues::item::AcceptFlags::Flag::CLOEXEC]);
		}), on_exit([](Tracee &, const auto &sc) {
			check_accept_exit(sc);
		}),
		"accept4()"
	),
	make_spec<clues::ShutdownSystemCall>(SystemCallNr::SHUTDOWN, Invokers{
			[]() {
				accept_conn([](int sock) {
					sockaddr_in ip;
					set_socklen(sizeof(ip));
					int sock2 = accept(sock, (sockaddr*)&ip, get_socklen_ptr());
					syscall(SYS_shutdown, sock2, SHUT_WR);
				});
			},
			I386_CROSS_ABI(([]() {
				accept_conn([](int sock) {
					sockaddr_in ip;
					set_socklen(sizeof(ip));
					int sock2 = accept(sock, (sockaddr*)&ip, get_socklen_ptr());
					syscall32(SyscallNr32::SHUTDOWN, sock2, SHUT_WR);
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.sockfd.fd() == THIRD_FD);
			VERIFY(sc.how.direction() ==
					clues::item::ShutdownType::Direction::WRITE);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		})
	),
	make_spec<clues::SocketCall_Shutdown>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				accept_conn([](int sock) {
					struct sockaddr_in addr;
					set_socklen(sizeof(addr));
					int conn = accept(sock, (sockaddr*)&addr, get_socklen_ptr());
					socketcall(SYS_SHUTDOWN, conn, SHUT_WR);
				});
			}), IgnoreCalls{7})
			I386_CROSS_ABI(([]() {
				accept_conn([](int sock) {
					struct sockaddr_in addr;
					set_socklen(sizeof(addr));
					int conn = accept(sock, (sockaddr*)&addr, get_socklen_ptr());

					socketcall32(SYS_SHUTDOWN, conn, SHUT_WR);
				});
			}), IgnoreCalls{8})
		}, on_entry([](Tracee &, const auto &sc) {
			VERIFY(sc.sockfd.fd() == THIRD_FD);
			VERIFY(sc.how.direction() ==
					clues::item::ShutdownType::Direction::WRITE);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"shutdown()"
	),
	make_spec<clues::GetSockNameSystemCall>(SystemCallNr::GETSOCKNAME, Invokers{
			[]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				if (bind(sock, (struct sockaddr*)&unix, addrlen) == 0) {
					set_socklen(sizeof(unix));
					syscall(SYS_getsockname, sock, &unix, get_socklen_ptr());
				}
			},
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				auto unix = alloc_struct32<sockaddr_un>();
				const auto bind_len = setup_unixaddr(*unix);
				if (bind(sock, (struct sockaddr*)unix, bind_len) == 0) {
					set_socklen(sizeof(struct sockaddr_un));
					syscall32(SyscallNr32::GETSOCKNAME, sock, unix, get_socklen_ptr());
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_getaddr_entry(sc, sizeof(sockaddr_un));
		}), on_exit([](Tracee &, const auto &sc) {
			check_getaddr_exit(sc);
			auto addr = std::get<cosmos::UnixAddress>(*sc.addr.addr());
			// skip the null-byte
			VERIFY(addr.getPath() == UNIX_PATH.substr(1));
			VERIFY(*sc.addrlen.filled() > 2);
		})
	),
	make_spec<clues::GetPeerNameSystemCall>(SystemCallNr::GETPEERNAME, Invokers{
			[]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				sockaddr_in ip;
				ip.sin_family = AF_INET;
				ip.sin_port = htons(1234);
				ip.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

				if (connect(sock, (struct sockaddr*)&ip, sizeof(ip)) == 0) {
					set_socklen(sizeof(ip));
					syscall(SYS_getpeername, sock, &ip, get_socklen_ptr());
				}
			},
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				auto ip = alloc_struct32<sockaddr_in>();
				ip->sin_family = AF_INET;
				ip->sin_port = htons(1234);
				ip->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

				if (connect(sock, (struct sockaddr*)ip, sizeof(*ip)) == 0) {
					set_socklen(sizeof(*ip));
					syscall32(SyscallNr32::GETPEERNAME, sock, ip, get_socklen_ptr());
				}
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_getaddr_entry(sc, sizeof(sockaddr_in));
		}), on_exit([](Tracee &, const auto &sc) {
			check_getaddr_exit(sc);
			auto addr = std::get<cosmos::IP4Address>(
					*sc.addr.addr());
			VERIFY(addr.ipAsString() == "127.0.0.1");
			VERIFY(addr.port().toHost() == 1234);
			VERIFY(*sc.addrlen.filled() == sizeof(sockaddr_in));
		})
	),
	make_spec<clues::SocketCall_GetSockName>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				sockaddr_un unix;
				const auto addrlen = setup_unixaddr(unix);
				if (bind(sock, (struct sockaddr*)&unix, addrlen) == 0) {
					set_socklen(sizeof(unix));
					socketcall(SYS_GETSOCKNAME, sock, &unix, get_socklen_ptr());
				}
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
				auto unix = alloc_struct32<sockaddr_un>();
				const auto bind_len = setup_unixaddr(*unix);
				if (bind(sock, (struct sockaddr*)unix, bind_len) == 0) {
					set_socklen(sizeof(struct sockaddr_un));
					socketcall32(SYS_GETSOCKNAME, sock, unix, get_socklen_ptr());
				}
			}), IgnoreCalls{4})
		}, on_entry([](Tracee &, const auto &sc) {
			check_getaddr_entry(sc, sizeof(sockaddr_un));
		}), on_exit([](Tracee &, const auto &sc) {
			check_getaddr_exit(sc);
			auto addr = std::get<cosmos::UnixAddress>(*sc.addr.addr());
			// skip the null-byte
			VERIFY(addr.getPath() == UNIX_PATH.substr(1));
			VERIFY(*sc.addrlen.filled() > 2);
		}),
		"getsockname()"
	),
	make_spec<clues::SocketCall_GetPeerName>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				sockaddr_in ip;
				ip.sin_family = AF_INET;
				ip.sin_port = htons(1234);
				ip.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

				if (connect(sock, (struct sockaddr*)&ip, sizeof(ip)) == 0) {
					set_socklen(sizeof(ip));
					socketcall(SYS_GETPEERNAME, sock, &ip, get_socklen_ptr());
				}
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int sock = socket(AF_INET, SOCK_DGRAM, 0);
				auto ip = alloc_struct32<sockaddr_in>();
				ip->sin_family = AF_INET;
				ip->sin_port = htons(1234);
				ip->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

				if (connect(sock, (struct sockaddr*)ip, sizeof(*ip)) == 0) {
					set_socklen(sizeof(*ip));
					socketcall32(SYS_GETPEERNAME, sock, ip, get_socklen_ptr());
				}
			}), IgnoreCalls{4})
		}, on_entry([](Tracee &, const auto &sc) {
			check_getaddr_entry(sc, sizeof(sockaddr_in));
		}), on_exit([](Tracee &, const auto &sc) {
			check_getaddr_exit(sc);
			auto addr = std::get<cosmos::IP4Address>(
					*sc.addr.addr());
			VERIFY(addr.ipAsString() == "127.0.0.1");
			VERIFY(addr.port().toHost() == 1234);
			VERIFY(*sc.addrlen.filled() == sizeof(sockaddr_in));
		}),
		"getpeername()"
	),
	make_spec<clues::RecvFromSystemCall>(SystemCallNr::RECVFROM, Invokers{
			[]() {
				do_receive_unix([](int sock) {
					sockaddr_un unix;
					unix.sun_family = AF_UNIX;
					char in_data[128];

					set_socklen(sizeof(unix));

					syscall(SYS_recvfrom, sock, in_data, sizeof(in_data),
							MSG_NOSIGNAL, (sockaddr*)&unix, get_socklen_ptr());
				});
			},
			I386_CROSS_ABI(([]() {
				do_receive_unix([](int sock) {
					auto unix = alloc_struct32<sockaddr_un>();
					unix->sun_family = AF_UNIX;
					auto in_data = alloc32<char*>(128);
					set_socklen(sizeof(*unix));

					syscall32(SyscallNr32::RECVFROM, sock, in_data,
							128, MSG_NOSIGNAL, unix, get_socklen_ptr());
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_recv_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_recvfrom_exit(sc);
		})
	),
	make_spec<clues::SendToSystemCall>(SystemCallNr::SENDTO, Invokers{
			[]() {
				do_send_unix([](int send_sock, int) {
					sockaddr_un unix;
					unix.sun_family = AF_UNIX;
					memcpy(unix.sun_path, UNIX_RECEIVER.data(), UNIX_RECEIVER.size());
					const auto addrlen = 2 + UNIX_RECEIVER.size();

					syscall(SYS_sendto, send_sock, SEND_DATA.data(), SEND_DATA.size(),
							MSG_NOSIGNAL, (sockaddr*)&unix, addrlen);
				});
			},
			I386_CROSS_ABI(([]() {
				do_send_unix([](int sock, int) {
					auto unix = alloc_struct32<sockaddr_un>();
					unix->sun_family = AF_UNIX;
					memcpy(unix->sun_path, UNIX_RECEIVER.data(), UNIX_RECEIVER.size());
					constexpr size_t SEND_DATA_SIZE = 8;
					auto send_data = alloc32<char*>(SEND_DATA_SIZE);
					memcpy(send_data, "testdata", SEND_DATA_SIZE);

					const auto addrlen = 2 + UNIX_RECEIVER.size();

					syscall32(SyscallNr32::SENDTO, sock, send_data,
							SEND_DATA_SIZE, MSG_NOSIGNAL, unix, addrlen);
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_sendto_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_send_exit(sc);
		})
	),
	make_spec<clues::SocketCall_Recv>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				do_receive_unix([](int sock) {
					char in_data[128];
					socketcall(SYS_RECV, sock, in_data, sizeof(in_data), MSG_NOSIGNAL);
				});
			}), IgnoreCalls{4})
			I386_CROSS_ABI(([]() {
				do_receive_unix([](int sock) {
					auto in_data = alloc32<char*>(128);

					socketcall32(SYS_RECV, sock, in_data, 128, MSG_NOSIGNAL);
				});
			}), IgnoreCalls{6})
		}, on_entry([](Tracee &, const auto &sc) {
			check_recv_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_recv_exit(sc);
		}),
		"recv()"
	),
	make_spec<clues::SocketCall_RecvFrom>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				do_receive_unix([](int sock) {
					char in_data[128];
					sockaddr_un unix;
					unix.sun_family = AF_UNIX;
					set_socklen(sizeof(unix));

					socketcall(SYS_RECVFROM, sock, in_data, sizeof(in_data),
							MSG_NOSIGNAL, &unix, get_socklen_ptr());
				});
			}), IgnoreCalls{4})
			I386_CROSS_ABI(([]() {
				do_receive_unix([](int sock) {
					auto in_data = alloc32<char*>(128);
					auto unix = alloc_struct32<sockaddr_un>();;
					unix->sun_family = AF_UNIX;
					set_socklen(sizeof(*unix));

					socketcall32(SYS_RECVFROM, sock, in_data, 128,
							MSG_NOSIGNAL, unix, get_socklen_ptr());
				});
			}), IgnoreCalls{7})
		}, on_entry([](Tracee &, const auto &sc) {
			check_recv_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_recvfrom_exit(sc);
		}),
		"recvfrom()"
	),
	make_spec<clues::SocketCall_Send>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				do_send_unix([](int send_sock, int) {
					socketcall(SYS_SEND, send_sock, SEND_DATA.data(), SEND_DATA.size(), MSG_NOSIGNAL);
				});
			}), IgnoreCalls{3})
			I386_CROSS_ABI(([]() {
				do_send_unix([](int send_sock, int) {
					auto send_data = alloc32<char*>(SEND_DATA.size());
					memcpy(send_data, SEND_DATA.data(), SEND_DATA.size());
					socketcall32(SYS_SEND, send_sock, send_data,
							SEND_DATA.size(), MSG_NOSIGNAL);
				});
			}), IgnoreCalls{5})
		}, on_entry([](Tracee &, const auto &sc) {
			check_send_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_send_exit(sc);
		}),
		"send()"
	),
	make_spec<clues::SocketCall_SendTo>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				do_send_unix([](int send_sock, int) {
					sockaddr_un unix;
					unix.sun_family = AF_UNIX;
					memcpy(unix.sun_path, UNIX_RECEIVER.data(), UNIX_RECEIVER.size());
					const auto addrlen = 2 + UNIX_RECEIVER.size();
					socketcall(SYS_SENDTO, send_sock, SEND_DATA.data(), SEND_DATA.size(),
							MSG_NOSIGNAL, &unix, addrlen);
				});
				}), IgnoreCalls{3})
			I386_CROSS_ABI(([]() {
				do_send_unix([](int send_sock, int) {
					auto addr = alloc_struct32<sockaddr_un>();
					addr->sun_family = AF_UNIX;
					memcpy(addr->sun_path, UNIX_RECEIVER.data(), UNIX_RECEIVER.size());
					auto send_data = alloc32<char*>(SEND_DATA.size());
					memcpy(send_data, SEND_DATA.data(), SEND_DATA.size());
					socketcall32(SYS_SENDTO, send_sock, send_data, SEND_DATA.size(),
							MSG_NOSIGNAL, addr, UNIX_RECEIVER.size() + 2);
				});
			}), IgnoreCalls{6})
		}, on_entry([](Tracee &, const auto &sc) {
			check_sendto_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_send_exit(sc);
		}),
		"sendto()"
	),
	make_spec<clues::RecvMsgSystemCall>(SystemCallNr::RECVMSG, Invokers{
			[]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_fds<false>(send_sock);
					recv_fds<false>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			},
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_fds32<false>(send_sock);
					recv_fds32<false>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_recvmsg_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_recvmsg_exit(sc);
		})
	),
	make_spec<clues::SendMsgSystemCall>(SystemCallNr::SENDMSG, Invokers{
			[]() {
				auto send_recv_cb = [](int send_sock, int) {
					send_fds<false>(send_sock);
				};

				do_send_unix(send_recv_cb);
			},
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_fds32<false>(send_sock);
					recv_fds32<false>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_sendmsg_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_sendmsg_exit(sc);
		})
	),
	make_spec<clues::SocketCall_RecvMsg>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_fds<false>(send_sock);
					recv_fds<true>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			// IgnoreCalls::AUTO won't work here, because of multiple
			// socketcalls happening.
			}), IgnoreCalls{4})
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_fds<false>(send_sock);
					recv_fds32<true>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_recvmsg_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_recvmsg_exit(sc);
		}),
		"recvmsg()"
	),
	make_spec<clues::SocketCall_SendMsg>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				auto send_recv_cb = [](int send_sock, int) {
					send_fds<true>(send_sock);
				};

				do_send_unix(send_recv_cb);
			// IgnoreCalls::AUTO won't work here, because of multiple
			// socketcalls happening.
			}), IgnoreCalls{3})
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int) {
					send_fds32<true>(send_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_sendmsg_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_sendmsg_exit(sc);
		}),
		"sendmsg()"
	),
	make_spec<clues::RecvMMsgSystemCall>(SystemCallNr::RECVMMSG, Invokers{
			[]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_multi<false>(send_sock);
					recv_multi<false>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			},
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_multi32<false>(send_sock);
					recv_multi32<false>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_recv_multi_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_recv_multi_exit(sc);
		})
	),
	make_spec<clues::SocketCall_RecvMMsg>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_multi<false>(send_sock);
					recv_multi<true>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			// IgnoreCalls::AUTO won't work here, because of multiple
			// socketcalls happening.
			}), IgnoreCalls{4})
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int recv_sock) {
					send_multi32<false>(send_sock);
					recv_multi32<true>(recv_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_recv_multi_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_recv_multi_exit(sc);
		}),
		"recvmmsg()"
	),
	make_spec<clues::SendMMsgSystemCall>(SystemCallNr::SENDMMSG, Invokers{
			[]() {
				auto send_recv_cb = [](int send_sock, int) {
					send_multi<false>(send_sock);
				};

				do_send_unix(send_recv_cb);
			},
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int) {
					send_multi32<false>(send_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_send_multi_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_send_multi_exit(sc);
		})
	),
	make_spec<clues::SocketCall_SendMMsg>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				auto send_recv_cb = [](int send_sock, int) {
					send_multi<true>(send_sock);
				};

				do_send_unix(send_recv_cb);
			// IgnoreCalls::AUTO won't work here, because of multiple
			// socketcalls happening.
			}), IgnoreCalls{3})
			I386_CROSS_ABI(([]() {
				auto send_recv_cb = [](int send_sock, int) {
					send_multi32<true>(send_sock);
				};

				do_send_unix(send_recv_cb);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			check_send_multi_entry(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			check_send_multi_exit(sc);
		}),
		"sendmmsg()"
	),

	/* for getsockopt/setsockopt we're restricting the coverage to one
	 * option for each data type, otherwise we'd need to create hundreds
	 * of extra tests */

	/* bool */

	make_spec<clues::GetBoolSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				int val = 1;
				set_socklen(sizeof(val));
				setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &val, get_socklen());
				getsockopt(fd, SOL_SOCKET, SO_BROADCAST, &val, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = 1;
				set_socklen(sizeof(*val));
				setsockopt(fd, SOL_SOCKET, SO_BROADCAST, val, get_socklen());
				syscall32(SyscallNr32::GETSOCKOPT, fd, SOL_SOCKET,
						SO_BROADCAST, val, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.optval.value() == 1);
		}),
		"bool"
	),
	make_spec<clues::SocketCall_GetBoolSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				int val = 1;
				set_socklen(sizeof(val));
				setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &val, get_socklen());
				socketcall(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_BROADCAST,
						&val, get_socklen_ptr());
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = 1;
				set_socklen(sizeof(*val));
				setsockopt(fd, SOL_SOCKET, SO_BROADCAST, val, get_socklen());
				socketcall32(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_BROADCAST,
						val, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.optval.value() == 1);
		}),
		"getsockopt(bool)"
	),
	make_spec<clues::SetBoolSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				int val = 1;
				const auto len = sizeof(val);
				setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &val, len);
			},
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = 1;
				int len = sizeof(*val);
				syscall32(SyscallNr32::SETSOCKOPT, fd, SOL_SOCKET, SO_BROADCAST, val, len);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.optval.value() == 1);
		}),
		"bool"
	),
	make_spec<clues::SocketCall_SetBoolSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				int val = 1;
				const auto len = sizeof(val);
				socketcall(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_BROADCAST, &val, len);
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = 1;
				int len = sizeof(*val);
				socketcall32(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_BROADCAST, val, len);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BROADCAST, sizeof(int));
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.optval.value() == 1);
		}),
		"setsockopt(bool)"
	),
	/* int */
	make_spec<clues::GetIntSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				int val = testvalues::PEEK_OFF;
				set_socklen(sizeof(val));
				setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &val, get_socklen());
				getsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &val, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = testvalues::PEEK_OFF;
				set_socklen(sizeof(*val));
				setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, val, get_socklen());
				syscall32(SyscallNr32::GETSOCKOPT, fd, SOL_SOCKET, SO_PEEK_OFF,
						val, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.optval.value() == testvalues::PEEK_OFF);
		}),
		"int"
	),
	make_spec<clues::SocketCall_GetIntSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				int val = testvalues::PEEK_OFF;
				set_socklen(sizeof(val));
				setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &val, get_socklen());
				socketcall(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_PEEK_OFF,
						&val, get_socklen_ptr());
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = testvalues::PEEK_OFF;
				set_socklen(sizeof(*val));
				setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, val, get_socklen());
				socketcall32(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_PEEK_OFF,
						val, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
			VERIFY(*sc.optval.value() == testvalues::PEEK_OFF);
		}),
		"getsockopt(int)"
	),
	make_spec<clues::SetIntSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				int val = testvalues::PEEK_OFF;
				const auto len = sizeof(val);
				setsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &val, len);
			},
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = testvalues::PEEK_OFF;
				int len = sizeof(*val);
				syscall32(SyscallNr32::SETSOCKOPT, fd, SOL_SOCKET, SO_PEEK_OFF,
						val, len);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.optval.value() == testvalues::PEEK_OFF);
		}),
		"int"
	),
	make_spec<clues::SocketCall_SetIntSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				int val = testvalues::PEEK_OFF;
				const auto len = sizeof(val);
				socketcall(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_PEEK_OFF, &val, len);
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				auto val = alloc_struct32<int>();
				*val = testvalues::PEEK_OFF;
				int len = sizeof(*val);
				socketcall32(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_PEEK_OFF, val, len);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_PEEK_OFF, sizeof(int));
			VERIFY(sc.hasResultValue());
			VERIFY(*sc.optval.value() == testvalues::PEEK_OFF);
		}),
		"setsockopt(int)"
	),
	/* string */
	make_spec<clues::GetStringSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
						testvalues::DEV.data(), testvalues::DEV.size()) != 0) {
					return;
				}
				char out[IFNAMSIZ];
				set_socklen(IFNAMSIZ);
				getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, out, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
						testvalues::DEV.data(), testvalues::DEV.size()) != 0) {
					return;
				}
				auto dev = alloc_struct32<char[IFNAMSIZ]>();
				set_socklen(sizeof(*dev));
				syscall32(SyscallNr32::GETSOCKOPT, fd, SOL_SOCKET, SO_BINDTODEVICE,
						dev, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, IFNAMSIZ);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, testvalues::DEV.size() + 1);
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.data() == testvalues::DEV);
		}),
		"string"
	),
	make_spec<clues::SocketCall_GetStringSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
						testvalues::DEV.data(), testvalues::DEV.size()) != 0) {
					return;
				}
				char out[IFNAMSIZ];
				set_socklen(IFNAMSIZ);
				socketcall(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_BINDTODEVICE,
						out, get_socklen_ptr());
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
						testvalues::DEV.data(), testvalues::DEV.size()) != 0) {
					return;
				}
				auto val = alloc_struct32<char[IFNAMSIZ]>();
				set_socklen(IFNAMSIZ);
				socketcall32(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_BINDTODEVICE,
						val, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, IFNAMSIZ);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, testvalues::DEV.size() + 1);
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.data() == testvalues::DEV);
		}),
		"getsockopt(string)"
	),
	make_spec<clues::SetStringSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
						testvalues::DEV.data(), testvalues::DEV.size());
			},
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				auto val = alloc_struct32<char[IFNAMSIZ]>();
				std::memcpy(val, testvalues::DEV.data(), testvalues::DEV.size() + 1);
				int len = testvalues::DEV.size();
				syscall32(SyscallNr32::SETSOCKOPT, fd, SOL_SOCKET, SO_BINDTODEVICE,
						val, len);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, testvalues::DEV.size());
			VERIFY(sc.optval.data() == testvalues::DEV);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, testvalues::DEV.size());
			VERIFY(sc.hasResultValue());
		}),
		"string"
	),
	make_spec<clues::SocketCall_SetStringSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
				socketcall(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_BINDTODEVICE, 
						testvalues::DEV.data(), testvalues::DEV.size());
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
				auto val = alloc_struct32<char[IFNAMSIZ]>();
				std::memcpy(val, testvalues::DEV.data(), testvalues::DEV.size() + 1);
				int len = testvalues::DEV.size();
				socketcall32(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_BINDTODEVICE, val, len);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, testvalues::DEV.size());
			VERIFY(sc.optval.data() == testvalues::DEV);
		}), on_exit([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_BINDTODEVICE, testvalues::DEV.size());
			VERIFY(sc.hasResultValue());
		}),
		"setsockopt(string)"
	),
	make_spec<clues::SetClassicBPFSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				sockopt_attach_filter();
			},
			I386_CROSS_ABI(([]() {
				sockopt_attach_filter32();
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			sockopt_verify_filter(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"struct fprog*"
	),
	make_spec<clues::SocketCall_SetClassicBPFSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				sockopt_attach_filter(true);
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				sockopt_attach_filter32(true);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			sockopt_verify_filter(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"setsockopt(struct fprog*)"
	),
	make_spec<clues::GetFilterSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				auto s = sockopt_attach_filter();
				sockopt_get_filter(s);
			},
			I386_CROSS_ABI(([]() {
				auto s = sockopt_attach_filter();
				sockopt_get_filter32(s);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_GET_FILTER, 1);
			sockopt_verify_unfilled_filter(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_filter(sc);
		}),
		"struct fprog*"
	),
	make_spec<clues::SocketCall_GetFilterSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				auto s = sockopt_attach_filter();
				sockopt_get_filter(s, true);
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				auto s = sockopt_attach_filter();
				sockopt_get_filter32(s, true);
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_GET_FILTER, 1);
			sockopt_verify_unfilled_filter(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_filter(sc);
		}),
		"getsockopt(struct fprog*)"
	),
	make_spec<clues::GetDomainSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int domain;
				set_socklen(sizeof(domain));
				getsockopt(s, SOL_SOCKET, SO_DOMAIN,
						&domain, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto domain = alloc_struct32<int>();
				set_socklen(sizeof(*domain));
				syscall32(SyscallNr32::GETSOCKOPT, s, SOL_SOCKET, SO_DOMAIN,
						domain, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_DOMAIN, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.value() == clues::item::SocketDomain::INET);
		}),
		"SocketDomain"
	),
	make_spec<clues::SocketCall_GetDomainSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int domain;
				set_socklen(sizeof(domain));
				socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_DOMAIN,
						&domain, get_socklen_ptr());
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto domain = alloc_struct32<int>();
				set_socklen(sizeof(*domain));
				socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_DOMAIN,
						domain, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_DOMAIN, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.value() == clues::item::SocketDomain::INET);
		}),
		"getsockopt(SocketDomain)"
	),
	make_spec<clues::GetTypeSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int type;
				set_socklen(sizeof(type));
				getsockopt(s, SOL_SOCKET, SO_TYPE, &type, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto type = alloc_struct32<int>();
				set_socklen(sizeof(*type));
				syscall32(SyscallNr32::GETSOCKOPT, s, SOL_SOCKET, SO_TYPE,
						type, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_TYPE, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.value() == clues::item::SocketType::DGRAM);
		}),
		"SocketType"
	),
	make_spec<clues::SocketCall_GetTypeSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int type;
				set_socklen(sizeof(type));
				socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_TYPE, &type, get_socklen_ptr());
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto type = alloc_struct32<int>();
				set_socklen(sizeof(*type));
				socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_TYPE, type, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_TYPE, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.value() == clues::item::SocketType::DGRAM);
		}),
		"getsockopt(SocketType)"
	),
	make_spec<clues::GetProtocolSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int prot;
				set_socklen(sizeof(prot));
				getsockopt(s, SOL_SOCKET, SO_PROTOCOL, &prot, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto prot = alloc_struct32<int>();
				set_socklen(sizeof(*prot));
				syscall32(SyscallNr32::GETSOCKOPT, s, SOL_SOCKET, SO_PROTOCOL,
						prot, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PROTOCOL, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			const auto prot = sc.optval.prot();
			using IPProtocol = clues::item::SocketProtocol::IPProtocol;
			VERIFY(std::holds_alternative<IPProtocol>(prot));
			VERIFY(std::get<IPProtocol>(prot) == IPProtocol::UDP);
		}),
		"SocketProtocol"
	),
	make_spec<clues::SocketCall_GetProtocolSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int prot;
				set_socklen(sizeof(prot));
				socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_PROTOCOL,
						&prot, get_socklen_ptr());
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto prot = alloc_struct32<int>();
				set_socklen(sizeof(*prot));
				socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_PROTOCOL,
						prot, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PROTOCOL, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			const auto prot = sc.optval.prot();
			using IPProtocol = clues::item::SocketProtocol::IPProtocol;
			VERIFY(std::holds_alternative<IPProtocol>(prot));
			VERIFY(std::get<IPProtocol>(prot) == IPProtocol::UDP);
		}),
		"getsockopt(SocketProtocol)"
	),
	make_spec<clues::GetErrorSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int err;
				set_socklen(sizeof(err));
				getsockopt(s, SOL_SOCKET, SO_ERROR, &err, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto type = alloc_struct32<int>();
				set_socklen(sizeof(*type));
				syscall32(SyscallNr32::GETSOCKOPT, s, SOL_SOCKET, SO_ERROR,
						type, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_ERROR, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.value() == cosmos::Errno::NO_ERROR);
		}),
		"errno"
	),
	make_spec<clues::SocketCall_GetErrorSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int err;
				set_socklen(sizeof(err));
				socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_ERROR,
						&err, get_socklen_ptr());
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto err = alloc_struct32<int>();
				set_socklen(sizeof(*err));
				socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_ERROR,
						err, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_ERROR, sizeof(int));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			VERIFY(sc.optval.value() == cosmos::Errno::NO_ERROR);
		}),
		"getsockopt(errno)"
	),
	make_spec<clues::GetLingerSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_LINGER,
						&testvalues::LINGER, sizeof(testvalues::LINGER));
				struct linger li;
				set_socklen(sizeof(li));
				getsockopt(s, SOL_SOCKET, SO_LINGER, (void*)&li, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_LINGER,
						&testvalues::LINGER, sizeof(testvalues::LINGER));
				auto linger = alloc_struct32<struct linger>();
				set_socklen(sizeof(*linger));
				syscall32(SyscallNr32::GETSOCKOPT, s, SOL_SOCKET, SO_LINGER,
						linger, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_LINGER, sizeof(struct linger));
			VERIFY(!sc.optval.linger());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_linger(sc.optval);
		}),
		"struct linger"
	),
	make_spec<clues::SocketCall_GetLingerSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_LINGER,
						(void*)&testvalues::LINGER, sizeof(testvalues::LINGER));
				struct linger li;
				set_socklen(sizeof(li));
				socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_LINGER,
						&li, get_socklen_ptr());
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_LINGER,
						&testvalues::LINGER, sizeof(testvalues::LINGER));
				auto li = alloc_struct32<struct linger>();
				set_socklen(sizeof(*li));
				socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_LINGER,
						li, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_LINGER, sizeof(struct linger));
			VERIFY(!sc.optval.linger());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_linger(sc.optval);
		}),
		"getsockopt(struct linger)"
	),
	make_spec<clues::SetLingerSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_LINGER,
						(void*)&testvalues::LINGER, sizeof(testvalues::LINGER));
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto linger = copy_struct32(testvalues::LINGER);
				set_socklen(sizeof(*linger));
				syscall32(SyscallNr32::SETSOCKOPT, s, SOL_SOCKET, SO_LINGER,
						linger, get_socklen());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_LINGER, sizeof(struct linger));
			sockopt_verify_linger(sc.optval);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_linger(sc.optval);
		}),
		"struct linger"
	),
	make_spec<clues::SocketCall_SetLingerSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				socketcall(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_LINGER,
						&testvalues::LINGER, sizeof(testvalues::LINGER));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto linger = copy_struct32(testvalues::LINGER);
				socketcall32(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_LINGER,
						linger, sizeof(*linger));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_LINGER, sizeof(struct linger));
			sockopt_verify_linger(sc.optval);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_linger(sc.optval);
		}),
		"setsockopt(struct linger)"
	),
	make_spec<clues::GetPeerCredSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				with_socketpair(AF_UNIX, SOCK_DGRAM, [](int socks[2]) {
					struct ucred creds;
					set_socklen(sizeof(creds));
					getsockopt(socks[0], SOL_SOCKET, SO_PEERCRED,
							(void*)&creds, get_socklen_ptr());
				});
			},
			I386_CROSS_ABI(([]() {
				with_socketpair(AF_UNIX, SOCK_DGRAM, [](int socks[2]) {
					auto creds = alloc_struct32<struct ucred>();
					set_socklen(sizeof(*creds));
					syscall32(SyscallNr32::GETSOCKOPT, socks[0],
							SOL_SOCKET, SO_PEERCRED,
							creds, get_socklen_ptr());
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PEERCRED, sizeof(struct ucred));
		}), on_exit([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_peercreds(tracee, sc.optval);
		}),
		"struct ucred"
	),
	make_spec<clues::SocketCall_GetPeerCredSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				with_socketpair(AF_UNIX, SOCK_DGRAM, [](int socks[2]) {
					struct ucred creds;
					set_socklen(sizeof(creds));
					socketcall(SYS_GETSOCKOPT, socks[0], SOL_SOCKET, SO_PEERCRED,
						&creds, get_socklen_ptr());
				});
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				with_socketpair(AF_UNIX, SOCK_DGRAM, [](int socks[2]) {
					auto creds = alloc_struct32<struct ucred>();
					set_socklen(sizeof(*creds));
					socketcall32(SYS_GETSOCKOPT, socks[0], SOL_SOCKET, SO_PEERCRED,
							creds, get_socklen_ptr());
				});
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_PEERCRED, sizeof(struct ucred));
		}), on_exit([](Tracee &tracee, const auto &sc) {
			VERIFY(sc.hasResultValue());
			sockopt_verify_peercreds(tracee, sc.optval);
		}),
		"getsockopt(struct ucred)"
	),
	/*
	 * TODO:
	 * Currently only BPF-related socket options use file descriptors.
	 * Setting up a valid BPF file descriptor is quite complex, thus we
	 * only test setsockopt with an EBADF return at the moment.
	 */
	make_spec<clues::SetFileDescSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int fd = cosmos::to_integral(FIRST_FD);
				setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF,
							(void*)&fd, sizeof(fd));
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto fd = alloc_scalar32<int>(cosmos::to_integral(FIRST_FD));
				syscall32(SyscallNr32::SETSOCKOPT, s,
						SOL_SOCKET, SO_ATTACH_BPF,
						fd, sizeof(*fd));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_ATTACH_BPF, sizeof(int));
			VERIFY(sc.optval.value() != std::nullopt);
			VERIFY(*sc.optval.value() == FIRST_FD);
		}), on_exit([](Tracee &, const auto &sc) {
			/* EBADF return */
			VERIFY(sc.hasErrorCode());
		}),
		"fd"
	),
	make_spec<clues::SocketCall_SetFileDescSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				int fd = cosmos::to_integral(FIRST_FD);
				socketcall(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_ATTACH_BPF,
						&fd, sizeof(fd));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto fd = alloc_scalar32<int>(cosmos::to_integral(FIRST_FD));
				socketcall32(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_ATTACH_BPF,
						fd, sizeof(*fd));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_ATTACH_BPF, sizeof(int));
			VERIFY(sc.optval.value() != std::nullopt);
			VERIFY(*sc.optval.value() == FIRST_FD);
		}), on_exit([](Tracee &, const auto &sc) {
			/* EBADF return */
			VERIFY(sc.hasErrorCode());
		}),
		"setsockopt(fd)"
	),
	make_spec<clues::SetOldTimeValSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD,
							(void*)&testvalues::old_tv,
							sizeof(testvalues::old_tv));
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto tv32 = get_tv32_rcvtimeo_old();
				syscall32(SyscallNr32::SETSOCKOPT, s,
						SOL_SOCKET, SO_RCVTIMEO_OLD,
						tv32, sizeof(*tv32));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_OLD, get_timeval_size());
			verify_rcvtimeo_old(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"struct timeval* (old)"
	),
	make_spec<clues::SocketCall_SetOldTimeValSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				socketcall(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_OLD,
						(void*)&testvalues::old_tv,
						sizeof(testvalues::old_tv));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto tv32 = get_tv32_rcvtimeo_old();
				socketcall32(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_OLD,
						tv32, sizeof(*tv32));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_OLD, get_timeval_size());
			verify_rcvtimeo_old(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"setsockopt(struct timeval* (old))"
	),
	make_spec<clues::GetOldTimeValSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD,
							(void*)&testvalues::old_tv,
							sizeof(testvalues::old_tv));
				canon_timeval tv;
				set_socklen(sizeof(tv));
				getsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD,
						(void*)&tv, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD,
							(void*)&testvalues::old_tv,
							sizeof(testvalues::old_tv));
				auto tv32 = get_tv32_rcvtimeo_old();
				set_socklen(sizeof(*tv32));
				syscall32(SyscallNr32::GETSOCKOPT, s,
						SOL_SOCKET, SO_RCVTIMEO_OLD,
						tv32, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_OLD, get_timeval_size());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			verify_rcvtimeo_old(sc);
		}),
		"struct timeval* (old)"
	),
	make_spec<clues::SocketCall_GetOldTimeValSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD,
							(void*)&testvalues::old_tv,
							sizeof(testvalues::old_tv));
				canon_timeval tv;
				set_socklen(sizeof(tv));
				socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_OLD,
					&tv, get_socklen_ptr());
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD,
							(void*)&testvalues::old_tv,
							sizeof(testvalues::old_tv));
				auto tv32 = get_tv32_rcvtimeo_old();
				set_socklen(sizeof(*tv32));
				socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_OLD,
						tv32, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_OLD , get_timeval_size());
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			verify_rcvtimeo_old(sc);
		}),
		"getsockopt(struct timeval* (old))"
	),
	make_spec<clues::SetNewTimeValSockOptSystemCall>(SystemCallNr::SETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW,
							(void*)&testvalues::new_tv,
							sizeof(testvalues::new_tv));
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto tv32 = get_tv32_rcvtimeo_new();
				syscall32(SyscallNr32::SETSOCKOPT, s,
						SOL_SOCKET, SO_RCVTIMEO_NEW,
						tv32, sizeof(*tv32));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_NEW, sizeof(sock_timeval));
			verify_rcvtimeo_new(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"struct sock_timeval* (new)"
	),
	make_spec<clues::SocketCall_SetNewTimeValSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				socketcall(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_NEW,
						(void*)&testvalues::new_tv,
						sizeof(testvalues::new_tv));
			}), IgnoreCalls{1})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				auto tv32 = get_tv32_rcvtimeo_new();
				socketcall32(SYS_SETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_NEW,
						tv32, sizeof(*tv32));
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_setsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_NEW, sizeof(sock_timeval));
			verify_rcvtimeo_new(sc);
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
		}),
		"setsockopt(struct sock_timeval* (new))"
	),
	make_spec<clues::GetNewTimeValSockOptSystemCall>(SystemCallNr::GETSOCKOPT, Invokers{
			[]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW,
							(void*)&testvalues::new_tv,
							sizeof(testvalues::new_tv));
				auto tv_copy = testvalues::new_tv;
				set_socklen(sizeof(sock_timeval));
				getsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW,
						(void*)&tv_copy, get_socklen_ptr());
			},
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW,
							(void*)&testvalues::new_tv,
							sizeof(testvalues::new_tv));
				auto tv32 = get_tv32_rcvtimeo_new();
				set_socklen(sizeof(*tv32));
				syscall32(SyscallNr32::GETSOCKOPT, s,
						SOL_SOCKET, SO_RCVTIMEO_NEW,
						tv32, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_NEW, sizeof(sock_timeval));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			verify_rcvtimeo_new(sc);
		}),
		"struct sock_timeval* (new)"
	),
	make_spec<clues::SocketCall_GetNewTimeValSockOpt>(SystemCallNr::SOCKETCALL, Invokers{
			I386_ONLY(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW,
							(void*)&testvalues::new_tv,
							sizeof(testvalues::new_tv));
				sock_timeval tv;
				set_socklen(sizeof(tv));
				socketcall(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_NEW,
					&tv, get_socklen_ptr());
			}), IgnoreCalls{2})
			I386_CROSS_ABI(([]() {
				int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW,
							(void*)&testvalues::new_tv,
							sizeof(testvalues::new_tv));
				auto tv32 = get_tv32_rcvtimeo_new();
				set_socklen(sizeof(*tv32));
				socketcall32(SYS_GETSOCKOPT, s, SOL_SOCKET, SO_RCVTIMEO_NEW,
						tv32, get_socklen_ptr());
			}))
		}, on_entry([](Tracee &, const auto &sc) {
			verify_getsockopt(sc, SOL_SOCKET, SO_RCVTIMEO_NEW, sizeof(sock_timeval));
		}), on_exit([](Tracee &, const auto &sc) {
			VERIFY(sc.hasResultValue());
			verify_rcvtimeo_new(sc);
		}),
		"getsockopt(struct timeval* (new))"
	),
};

} // end anon ns

int main(const int argc, const char **argv) {
	SyscallTest test{TESTS};
	return test.run(argc, argv);
}
