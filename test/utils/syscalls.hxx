// C++
#include <charconv>
#include <cstdlib>
#include <iostream>
#include <functional>
#include <map>
#include <memory>
#include <vector>

// cosmos
#include <cosmos/compiler.hxx>
#include <cosmos/fs/filesystem.hxx>
#include <cosmos/fs/types.hxx>
#include <cosmos/memory.hxx>
#include <cosmos/proc/process.hxx>
#include <cosmos/string.hxx>

// clues
#include <clues/private/kernel/iovec.hxx>
#include <clues/private/kernel/mmap.hxx>
#include <clues/private/kernel/other.hxx>
#include <clues/private/kernel/sigaction.hxx>
#include <clues/private/kernel/time.hxx>
#include <clues/syscalls/all.hxx>
#include <clues/Tracee.hxx>
#include <clues/utils.hxx>

// Test
#include "TestBase.hxx"
#include "TraceeCreator.hxx"
#include "syscall32.inl"

using namespace std::string_literals;

/*
 * This is a template for collective unit tests for individual single system
 * calls.
 *
 * This is a test purely on library API level. We're setting up a child
 * process which executes a lambda function which executes a system call under
 * test, for which system call enter and exit callbacks are expected, again
 * running lambda functions, to verify the observed data.
 */

using clues::SystemCall;
using clues::Tracee;
using clues::SystemCallNr;
using clues::ForeignPtr;

namespace {

enum class IgnoreCalls : size_t {
	NONE = 0,
	/* don't count system calls but wait for the first occurrence */
	AUTO = SIZE_MAX
};

using SyscallInvoker = std::function<void (void)>;

/// A system call invocation config.
/*
 * A TestSpec will typically have at least one config for the default ABI. For
 * cross-ABI tracing e.g. I386 on X86_64 an additional entry will be created.
 */
struct InvokerConfig {
	SyscallInvoker invoker;
	IgnoreCalls ignore_calls = IgnoreCalls::AUTO;
	clues::ABI abi = clues::get_default_abi();

	/*
	 * this templated constructor enables implicit initialization of
	 * InvokerConfigs vector with lambdas.
	 **/
	template <typename F>
	InvokerConfig(F&& _invoker, IgnoreCalls _ignore = IgnoreCalls::AUTO, clues::ABI _abi = clues::get_default_abi()) :
		invoker{std::forward<F>(_invoker)},
		ignore_calls{_ignore},
		abi{_abi} {
	}

	/*
	 * alternative order of args to support I386_CROSS_ABI optional
	 * IgnoreCalls
	 */
	template <typename F>
	InvokerConfig(F&& _invoker, clues::ABI _abi, IgnoreCalls _ignore = IgnoreCalls::AUTO) :
		invoker{std::forward<F>(_invoker)},
		ignore_calls{_ignore},
		abi{_abi} {
	}
};

using Invokers = std::vector<InvokerConfig>;

/// System call test specification base type.
/**
 * Specializations of this type introduce the concrete system call type which
 * will be used in callback functions to check the instances.
 **/
struct TestSpecBase {
	clues::SystemCallNr nr;
	const Invokers invokers;
	/// a label to differentiate variants of the same system call, can be empty
	std::string_view variant = {};

	TestSpecBase(const clues::SystemCallNr _nr, const Invokers &_invokers,
			const std::string_view _variant) :
		nr{_nr},
		invokers(std::move(_invokers)),
		variant{_variant} {}

	virtual ~TestSpecBase() = default;

	/*
	 * The callbacks will be overridden by derived types to invoke
	 * verification callbacks using the downcasted system call type.
	 *
	 * SyscallInvoker will call them at the appropriate times.
	 */
	virtual void verifyEnter(Tracee &tracee, const SystemCall &sc) const = 0;
	virtual void verifyExit(Tracee &tracee, const SystemCall &sc) const = 0;
};

template <typename SC>
using VerifyCallback = std::function<void (Tracee &, const SC&)>;

/// A system call test specification coupled to its concrete SystemCall type.
template <typename SC>
struct TestSpec :
		public TestSpecBase {
public: // types

	using VerifyCB = VerifyCallback<SC>;

public: // functions

	TestSpec(const clues::SystemCallNr _nr, const Invokers &&_invokers,
			const VerifyCB &&_enter, const VerifyCB &&_exit,
			const std::string_view _variant = {}) :
		TestSpecBase{_nr, std::move(_invokers), _variant},
		m_enter{std::move(_enter)},
		m_exit{std::move(_exit)} {}

	void verifyEnter(Tracee &tracee, const SystemCall &sc) const override {
		m_enter(tracee, downcast(sc));
	}

	void verifyExit(Tracee &tracee, const SystemCall &sc) const override {
		m_exit(tracee, downcast(sc));
	}

protected: // functions

	static const SC& downcast(const SystemCall &sc) {
		return dynamic_cast<const SC&>(sc);
	}

protected: // data

	const VerifyCB m_enter;
	const VerifyCB m_exit;
};

/*
 * these are just syntactic sugar to make it clearly visible which callback is
 * for entry and which for exit verification in calls to `make_spec()`.
 */
template <typename Callable>
const Callable&& on_entry(const Callable &&cb) { return {std::move(cb)}; }

template <typename Callable>
const Callable&& on_exit(const Callable &&cb) { return {std::move(cb)}; }

using TestSpecPtr = std::shared_ptr<const TestSpecBase>;

/*
 * Allocates a concrete test spec for system call SC.
 */
template <typename SC>
TestSpecPtr make_spec(const clues::SystemCallNr nr, const Invokers &&invokers,
		const VerifyCallback<SC> &&enter, const VerifyCallback<SC> &&exit,
		const std::string_view variant = {}) {
	return std::make_shared<const TestSpec<SC>>(nr,
			std::move(invokers), std::move(enter),
			std::move(exit), variant);
}

/// An entry read from /proc/<pid>/maps
struct TraceeMemoryRange {
	uintptr_t start = 0;
	uintptr_t end = 0;
	std::string access;
	off_t offset = 0;
	cosmos::DeviceID dev{0};
	cosmos::Inode inode{0};
	std::string path;

	bool matches(const clues::ForeignPtr ptr) const {
		const auto raw_ptr = cosmos::to_integral(ptr);
		return raw_ptr >= start && raw_ptr < end;
	}
};

struct MemoryRangeVector :
		public std::vector<TraceeMemoryRange> {
	bool isStackPointer(const clues::ForeignPtr ptr) const {
		return containedInObjects(ptr, {"[stack]"});
	}

	bool isHeapPointer(const clues::ForeignPtr ptr) const {
		return containedInObjects(ptr, {"[heap]"});
	}

	bool isVariablePointer(const clues::ForeignPtr ptr) const {
		return containedInObjects(ptr, {
				"[heap]",
				"[stack]",
#ifdef __SANITIZE_ADDRESS__
				/* when running with address sanitizer then
				 * the memory is arranged differently in a lot
				 * of anonymous memory mappings, so be more
				 * forgiving in this context */
				"",
#endif
		});
	}

	bool containedInObjects(const clues::ForeignPtr ptr,
			const std::initializer_list<std::string_view> paths) const {
		auto matches_paths = [paths](const std::string &path) -> bool {
			for (const auto cand: paths) {
				if (path == cand)
					return true;
			}

			return false;
		};

		for (const auto &range: *this) {
			if (!matches_paths(range.path))
				continue;

			if (range.matches(ptr))
				return true;
		}

		return false;
	}

	bool containedAnywhere(const clues::ForeignPtr ptr) const {
		for (const auto &range: *this) {
			if (range.matches(ptr))
				return true;
		}

		return false;
	}
};

MemoryRangeVector parse_memory_map(const Tracee &proc);

/*
 * the first file descriptor number which will be used in tracee context.
 * used for comparison of file descriptor values observed.
 */
constexpr cosmos::FileNum FIRST_FD{4};
constexpr cosmos::FileNum SECOND_FD{5};
constexpr cosmos::FileNum THIRD_FD{6};
constexpr uintptr_t STACK_ADDR = sizeof(void*) == 8 ? 0x700000000000 : 0x70000000;
constexpr off_t LARGE_OFFSET64 = (1ULL << 32) + 2;
/*
 * global test state which can be used to carry over information from one test
 * case to another.
 */
std::map<std::string, bool> test_ctx_flags;
/*
 * this is updated for each tracee child process to contain its memory areas
 * from /proc/<pid>/maps.
 * it can be used to verify pointers observed during tracing are coming from
 * legit memory areas.
 */
MemoryRangeVector tracee_mem_ranges;
/*
 * this contains specially mapped 32-bit memory areas for 32-bit cross ABI
 * emulation tracing. These are updating during tracing runtime as soon as
 * mmap() calls with MAP_32BIT are observed during ignored system call
 * sequences. See SyscallTracer::check32BitMemMap().
 */
MemoryRangeVector tracee_32bit_ranges;

/*
 * whether the current test context is for a 32-bit cross ABI tracing system
 * call
 */
bool test_32bit_cross_abi = false;

[[ maybe_unused ]]
bool is_valid_variable_ptr(const clues::SystemCall &sc, const clues::ForeignPtr ptr) {
	if (tracee_mem_ranges.isVariablePointer(ptr))
		return true;

	if (sc.is32BitEmulationABI()) {
		return tracee_32bit_ranges.containedAnywhere(ptr);
	}

	return false;
}

class VerificationError :
	public std::exception {
public:
	explicit VerificationError(const std::string_view expression) :
			m_expression{expression} {
	}

	auto expression() const {
		return m_expression;
	}

protected:
	const std::string_view m_expression;
};

#define VERIFY(...) if (!(__VA_ARGS__)) { \
	throw VerificationError{#__VA_ARGS__}; \
}

#define VERIFY_FALSE(expr) VERIFY(!(expr))

/*
 * this is used to perform the same system call twice, which is useful when
 * output parameters are present and we want to verify that no old state
 * remains in the SystemCall object.
 */
#define TWICE(...) { \
	for (auto _: cosmos::Twice{}) { \
		(void)_; \
		__VA_ARGS__; \
	} \
}

class SyscallTracer :
		public clues::EventConsumer {
public:
	explicit SyscallTracer(const SystemCallNr nr,
			const TestSpecBase &test_spec,
			const IgnoreCalls ignore_calls = IgnoreCalls::NONE) :
				m_call_nr{nr},
				m_spec{test_spec},
				m_ignore_calls{ignore_calls} {
	}

protected:

	void syscallEntry(clues::Tracee &tracee,
			const SystemCall &call,
			const StatusFlags) override {
		if (m_ran_cbs) {
			return;
		} else if (!m_seen_initial_read) {
			return;
		} else if (m_ignore_calls != IgnoreCalls::AUTO &&
				m_current_call != cosmos::to_integral(m_ignore_calls)) {
			// we haven't reached the system call under test yet
			return;
		}

		if (call.callNr() != m_call_nr) {
			if (m_ignore_calls == IgnoreCalls::AUTO) {
				/* we're waiting until we encounter the call under test */
				return;
			}
			const auto sys_name = clues::SYSTEM_CALL_NAMES[cosmos::to_integral(call.callNr())];
			std::cerr << __FUNCTION__ << ": unexpected system call nr " << cosmos::to_integral(call.callNr()) << " (" << sys_name << ")\n";
			return;
		} else if (m_abi != clues::ABI::UNKNOWN && call.abi() != m_abi) {
			std::cerr << __FUNCTION__ << ": ABI mismatch for system call\n";
			return;
		}

		try {
			m_spec.verifyEnter(tracee, call);
			m_entry_good = true;
		} catch (const VerificationError &err) {
			std::cout << std::flush;
			std::cerr << std::format(
				"system call entry verification failed for expression '{}'",
				err.expression()
			) << std::endl;
			m_entry_good = false;
		}
	}

	void syscallExit(clues::Tracee &tracee,
			const SystemCall &call,
			const StatusFlags) override {
		if (m_ran_cbs) {
			return;
		} else if (!m_seen_initial_read) {
		       if (call.callNr() == clues::SystemCallNr::READ) {
				/* Tracee Creator performs a read() system
				 * call for synchronization which we need to
				 * skip */
				m_seen_initial_read = true;
			}
			return;
		}

		auto matching_call = call.callNr() == m_call_nr;
		if (m_ignore_calls != IgnoreCalls::AUTO) {
			matching_call &= m_current_call++ == cosmos::to_integral(m_ignore_calls);
		}

		if (!matching_call) {
			check32BitMemMap(call);
			// we haven't reached the system call under test yet
			return;
		}

		if (call.callNr() != m_call_nr) {
			std::cerr << __FUNCTION__ << ": unexpected system call nr " << cosmos::to_integral(call.callNr()) << "\n";
			return;
		}

		try {
			m_spec.verifyExit(tracee, call);
			m_exit_good = true;
		} catch (const VerificationError &err) {
			std::cout << std::flush;
			std::cerr << std::format(
				"system call exit verification failed for expression '{}'",
				err.expression()
			) << std::endl;
			m_exit_good = false;
		}
		m_ran_cbs = true;
	}

	void attached(clues::Tracee &proc) override {
		tracee_mem_ranges = parse_memory_map(proc);
		tracee_32bit_ranges.clear();
		m_creator->signalChild();
	}

	void exited(clues::Tracee&, const cosmos::WaitStatus,
			const StatusFlags) override {
		if (!m_ran_cbs) {
			if (m_entry_good && cosmos::in_list(m_call_nr, {clues::SystemCallNr::EXIT_GROUP})) {
				/* for exit system calls system-call-exit will
				 * never be observed */
				m_exit_good = true;
			} else {
				std::cerr << "never seen expected system call!\n";
			}
		}
	}

	void check32BitMemMap(const SystemCall &call) {
#ifdef COSMOS_X86
		/*
		 * for 32-bit cross ABI emulation tracing we place
		 * memory into a specially mmap'ed 32-bit memory area.
		 * this happens during the ignored system call phase.
		 *
		 * check for this situation to extract the memory
		 * range returned by the kernel to use it for pointer
		 * verification in tests.
		 */
		if (call.callNr() != SystemCallNr::MMAP)
			return;
		const auto &mmap_call = dynamic_cast<const clues::MmapSystemCall&>(call);
		const auto flags = mmap_call.flags.flags();
		using enum cosmos::mem::MapFlag;
		if (!flags.allOf({INTO_32BIT, ANONYMOUS}) ||
				mmap_call.flags.type() != cosmos::mem::MapType::PRIVATE)
			return;
		if (mmap_call.offset.value() != 0)
			return;
		if (mmap_call.fd.fd() != cosmos::FileNum::INVALID)
			return;

		/*
		 * synthesize a TraceeMemoryRange from this
		 */
		TraceeMemoryRange range;
		range.start = cosmos::to_integral(mmap_call.addr.ptr());
		range.end = range.start + mmap_call.length.value();
		range.access = "rw-p";
		tracee_32bit_ranges.emplace_back(range);
#else
		(void)call;
#endif
	}

public:

	void setCreator(TraceeCreator<SyscallInvoker> &creator) {
		/*
		 * we need this to synchronize exactly to the eventfd read()
		 * in the child in attached().
		 */
		m_creator = &creator;
	}

	void setABI(const clues::ABI abi) {
		m_abi = abi;
	}

	bool entryGood() const {
		return m_entry_good;
	}

	bool exitGood() const {
		return m_exit_good;
	}

protected:

	const SystemCallNr m_call_nr;
	const TestSpecBase &m_spec;
	bool m_entry_good = false;
	bool m_exit_good = false;
	bool m_seen_initial_read = false;
	bool m_ran_cbs = false;
	/*
	 * some system call tests need more than once system call (e.g.
	 * opening a file descriptor to operate on first.
	 *
	 * this counter determines how many system calls should be ignored
	 * before calling the verification callbacks.
	 */
	IgnoreCalls m_ignore_calls = IgnoreCalls::NONE;
	size_t m_current_call = 0;
	TraceeCreator<SyscallInvoker> *m_creator = nullptr;
	// for emulation targets this is set to the expected ABI
	clues::ABI m_abi = clues::ABI::UNKNOWN;
};

MemoryRangeVector parse_memory_map(const Tracee &proc) {

	MemoryRangeVector ret;

	auto from_hex = [](const std::string &s, auto &val) {
		std::from_chars(s.data(), s.data() + s.size(), val, 16);
	};

	auto parser = [from_hex, &ret](const std::string &line) -> bool {
		TraceeMemoryRange range;
		const auto parts = cosmos::split(line, " ");
		/* <memory-range> <access-bits> <offset> <dev-major>:<dev-minor> <inocde> [<path>] */
		if (parts.size() < 5 || parts.size() > 6)
			return false;

		const auto addrs = cosmos::split(parts[0], "-");

		if (addrs.size() != 2)
			return false;

		from_hex(addrs[0], range.start);
		from_hex(addrs[1], range.end);
		range.access = parts[1];
		from_hex(parts[2], range.offset);

		/* maj:min dev id */

		const auto devids = cosmos::split(parts[3], ":");
		if (devids.size() != 2)
			return false;

		unsigned int min, maj;

		from_hex(devids[0], maj);
		from_hex(devids[1], min);

		range.dev = cosmos::fs::make_device(cosmos::DeviceMajor{maj}, cosmos::DeviceMinor{min});

		ino_t inode;

		/* inode */
		from_hex(parts[4], inode);

		range.inode = cosmos::Inode{inode};

		if (parts.size() == 6) {
			range.path = parts[5];
		}

		ret.emplace_back(range);

		return false;
	};

	clues::parse_proc_file(proc, "maps", parser);
	return ret;
}

template <typename TEST_ARRAY>
class SyscallTest :
	public cosmos::TestBase {
public:
	explicit SyscallTest(const TEST_ARRAY &tests) :
		m_tests{tests} {
	}

protected:

	void runTests() override;

	void runTrace(
		const SystemCallNr nr,
		SyscallInvoker invoker,
		const TestSpecBase &spec,
		const IgnoreCalls ignore_calls = IgnoreCalls::NONE,
		const clues::ABI abi = clues::ABI::UNKNOWN,
		const std::string_view variant = "");
protected:
	std::string m_syscall_filter;
	const TEST_ARRAY &m_tests;
};

/// path to the exiter helper
[[ maybe_unused ]]
std::string exiter;

template <typename TEST_ARRAY>
void SyscallTest<TEST_ARRAY>::runTests() {
	// suppress unused function warning
	(void)is_valid_variable_ptr;

	exiter = findHelper("exiter");

	if (m_argv.size() == 2) {
		m_syscall_filter = m_argv[1];
	}

	for (const auto &spec: m_tests) {
		/*
		 * extra ABIs can also be supported if the system call is not
		 * otherwise not natively supported on this ABI, e.g.
		 * fcntl64() is used in 32-bit emulation for I386 only, when
		 * running a x86_64 tracer.
		 */
		for (const auto &cfg: spec->invokers) {
			runTrace(spec->nr, cfg.invoker,
				*spec,
				cfg.ignore_calls,
				cfg.abi,
				spec->variant);
		}
	}
}

template <typename TEST_ARRAY>
void SyscallTest<TEST_ARRAY>::runTrace(
		const SystemCallNr nr,
		SyscallInvoker invoker,
		const TestSpecBase &spec,
		const IgnoreCalls ignore_calls,
		const clues::ABI abi,
		const std::string_view variant) {
	const auto name = clues::SYSTEM_CALL_NAMES[cosmos::to_integral(nr)];

	if (!m_syscall_filter.empty()) {
		if (m_syscall_filter != name) {
			return;
		}
	}

	std::vector<std::string_view> extra_labels;
	if (abi != clues::ABI::UNKNOWN && abi != clues::get_default_abi()) {
		extra_labels.push_back(clues::get_abi_label(abi));
		test_32bit_cross_abi = true;
	} else {
		test_32bit_cross_abi = false;
	}

	if (!variant.empty()) {
		extra_labels.push_back(variant);
	}

	std::string extra_label;

	if (!extra_labels.empty()) {
		extra_label += " [";
		std::string comma;
		for (const auto label: extra_labels) {
			if (!comma.empty()) {
				extra_label += comma;
			} else {
				comma = ", ";
			}
			extra_label += label;
		}
		extra_label += "]";
	}

	START_TEST(cosmos::sprintf("testing system call '%s'%s",
				&name[0],
				extra_label.c_str()
	));
	SyscallTracer tracer{nr, spec, ignore_calls};

	SyscallInvoker invoker_wrapper = [abi, &invoker]() -> void {
#ifdef COSMOS_X86_64
		if (abi == clues::ABI::I386) {
			_32bit_cross_abi = true;
		}
#endif
		invoker();
	};

	TraceeCreator creator{std::move(invoker_wrapper), tracer};
	tracer.setCreator(creator);
	tracer.setABI(abi);
	try {
		creator.run(clues::FollowChildren{false},
				/*explicit_signal=*/true);
	} catch (const std::exception &ex) {
		std::cerr << "test failed: " << ex.what() << std::endl;
	}
	RUN_STEP("system call entry good", tracer.entryGood());
	RUN_STEP("system call exit good", tracer.exitGood());
}

} // end anon ns
