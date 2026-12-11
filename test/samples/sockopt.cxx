#include <utility>
#include <stdint.h>

#include <netinet/in.h>
#include <unistd.h>
#include <sys/socket.h>
#include <net/if.h>
#include <unistd.h>
#include <string>
#include <linux/filter.h>
#include <linux/socket.h>

#include <cosmos/compiler.hxx>
#include <cosmos/net/network.hxx>
#include <clues/items/sockopt.hxx>
#include "../utils/types.hxx"

namespace {

#ifdef COSMOS_I386
bool avoid_socketcall = false;
#endif

template <typename T>
int set_opt(int sock, const int level, const int name, const T &val) {
#ifdef COSMOS_I386
	if (avoid_socketcall) {
		return ::syscall(SYS_setsockopt, sock, level, name, &val, sizeof(val));
	}
#endif
	return ::setsockopt(sock, level, name, &val, sizeof(val));
}

template <typename T>
int set_sock_opt(int sock, const int name, const T &val) {
	return set_opt(sock, SOL_SOCKET, name, val);
}

int set_sock_int_opt(int sock, const int name, const int val) {
	return set_sock_opt(sock, name, val);
}

template <typename T>
std::pair<int, int> get_opt(int sock, const int level, const int name, T &val) {
#ifdef COSMOS_I386
	if (avoid_socketcall) {
		socklen_t len = sizeof(val);
		auto ret = ::syscall(SYS_getsockopt, sock, level, name, &val, &len);
		return std::make_pair(ret, len);
	}
#endif
	socklen_t len = sizeof(val);
	auto ret = ::getsockopt(sock, level, name, &val, &len);
	return std::make_pair(ret, len);
}

template <typename T>
std::pair<int, int> get_sock_opt(int sock, const int name, T &val) {
	return get_opt(sock, SOL_SOCKET, name, val);
}

std::pair<int, int> get_int_opt(int sock, const int level, const int name) {
	int val;
	auto [ret, len] = get_opt(sock, level, name, val);
	if (ret != 0) {
		val = 0;
	}

	return std::make_pair(ret, val);
}

std::pair<int, int> get_sock_int_opt(int sock, const int name) {
	return get_int_opt(sock, SOL_SOCKET, name);
}

void sol_socket() {
	int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

	get_sock_int_opt(s, SO_DONTROUTE);
	set_sock_int_opt(s, SO_DONTROUTE, 1);

	/* test incomplete option read */
	int i = 4711;
	socklen_t len = 0;
	getsockopt(s, SOL_SOCKET, SO_DONTROUTE, &i, &len);

	get_sock_int_opt(s, SO_BROADCAST);

	set_sock_int_opt(s, SO_BROADCAST, 1);

	/* test bad option name */
	get_sock_int_opt(s, 348734873);
	/* test bad option level */
	get_sock_int_opt(s, 349834);

	set_sock_int_opt(s,  SO_PRIORITY, 20);
	get_sock_int_opt(s, SO_PRIORITY);

	std::string stropt;
	stropt = "lo";
	setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, stropt.c_str(), stropt.size());

	stropt.resize(IFNAMSIZ);
	len = stropt.size();
	getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, stropt.data(), &len);

	const auto loopback_index = cosmos::net::name_to_index("lo");

	set_sock_int_opt(s, SO_BINDTOIFINDEX, (int)loopback_index);
	get_sock_int_opt(s, SO_BINDTOIFINDEX);

	struct sock_fprog fprog;
	fprog.len = 1;
	struct sock_filter filter;
	filter = BPF_STMT(BPF_RET | BPF_K, 0);
	fprog.filter = &filter;

	/*
	 * note that attaching a filter is not allowed on TCP (SOCK_DGRAM)
	 * sockets without CAP_NET_ADMIN.
	 */
	setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));
	fprog.len = 1;
	len = 1; // number of socket filter entries available for output
	getsockopt(s, SOL_SOCKET, SO_GET_FILTER, &filter, &len);

	set_sock_int_opt(s, SO_ATTACH_BPF, 10);
	get_sock_int_opt(s, SO_ATTACH_BPF);

	get_sock_int_opt(s, SO_DOMAIN);
	set_sock_int_opt(s,  SO_DOMAIN, AF_INET6);

	get_sock_int_opt(s, SO_TYPE);
	set_sock_int_opt(s, SO_TYPE, SOCK_STREAM);

	get_sock_int_opt(s, SO_ERROR);
	set_sock_int_opt(s, SO_ERROR, EAGAIN);

	struct linger lng;
	lng.l_onoff = 1;
	lng.l_linger = 12;

	set_sock_opt(s, SO_LINGER, lng);
	get_sock_opt(s, SO_LINGER, lng);

	int unix_socks[2];
	socketpair(AF_UNIX, SOCK_DGRAM, 0, unix_socks);

	struct ucred creds;
	get_sock_opt(unix_socks[0], SO_PEERCRED, creds);
	set_sock_opt(unix_socks[1], SO_PEERCRED, creds);

	get_sock_int_opt(s, SO_PROTOCOL);
	set_sock_int_opt(s, SO_PROTOCOL, IPPROTO_IP);

	set_sock_int_opt(s, SO_REUSEPORT, 1);
	setsockopt(s, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &fprog, sizeof(fprog));
	len = sizeof(fprog);
	getsockopt(s, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &fprog, &len);

	set_sock_int_opt(s, SO_ATTACH_REUSEPORT_EBPF, 10);
	get_sock_int_opt(s, SO_ATTACH_REUSEPORT_EBPF);

	canon_timeval tv;
	tv.tv_sec = 100;
	tv.tv_usec = 1000;
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD, &tv, sizeof(tv));
	len = sizeof(tv);
	getsockopt(s, SOL_SOCKET, SO_RCVTIMEO_OLD, &tv, &len);

	clues::timespec64 ts;
	ts.tv_sec = 10;
	ts.tv_nsec = 20;
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW, &ts, sizeof(ts));
	len = sizeof(ts);
	getsockopt(s, SOL_SOCKET, SO_RCVTIMEO_NEW, &ts, &len);

	set_sock_int_opt(s, SO_BUF_LOCK, SOCK_RCVBUF_LOCK);
	get_sock_int_opt(s, SO_BUF_LOCK);

	auto [ret, pidfd] = get_sock_int_opt(unix_socks[0], SO_PEERPIDFD);
	if (ret == 0) {
		close(pidfd);
	}

	uint64_t net_ns;
	get_sock_opt<uint64_t>(s, SO_NETNS_COOKIE, net_ns);

	cosmos::SocketOptions::DMABufToken dma;
	dma.token_start = 100;
	dma.token_count = 32;
	set_sock_opt(s, SO_DEVMEM_DONTNEED, dma);

	struct sock_txtime txtime;
	get_sock_opt(s, SO_TXTIME, txtime);
	txtime.flags = SOF_TXTIME_DEADLINE_MODE;
	set_sock_opt(s, SO_TXTIME, txtime);

	uint32_t meminfo[SK_MEMINFO_VARS];
	get_sock_opt(s, SO_MEMINFO, meminfo);

	set_sock_int_opt(s, SO_TIMESTAMP, 1);
	set_sock_int_opt(s, SO_TIMESTAMPNS_OLD, 1);
	set_sock_int_opt(s, SO_TIMESTAMP_NEW, 1);

	so_timestamping timestamping;
	get_sock_opt(s, SO_TIMESTAMPING_NEW, timestamping);
	timestamping.flags = SOF_TIMESTAMPING_OPT_CMSG;
	timestamping.bind_phc = 0;
	set_sock_opt(s, SO_TIMESTAMPING_OLD, timestamping);
	// alternative variant which only passes flags, no struct
	set_sock_opt(s, SO_TIMESTAMPING_OLD, SOF_TIMESTAMPING_RAW_HARDWARE);

	close(s);
	/* this is for testing a proper `int` (non-bool) option */
	set_sock_int_opt(unix_socks[0], SO_PEEK_OFF, 13);
	get_sock_int_opt(unix_socks[0], SO_PEEK_OFF);
	close(unix_socks[0]);
	close(unix_socks[1]);
}

} // end ns

int main(const int argc, const char **argv) {
#ifdef COSMOS_I386
	if (argc == 2) {
		if (std::string{argv[1]} == "--avoid-socketcall") {
			avoid_socketcall = true;
		}
	}
#else
	(void)argc;
	(void)argv;
#endif
	sol_socket();
}
