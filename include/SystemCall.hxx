#pragma once

// C++
#include <iosfwd>
#include <optional>
#include <string_view>

// cosmos
#include <cosmos/error/RuntimeError.hxx>
#include <cosmos/proc/ptrace.hxx>
#include <cosmos/SizedArray.hxx>

// clues
#include <clues/ErrnoResult.hxx>
#include <clues/items/error.hxx>
#include <clues/sysnrs/fwd.hxx>
#include <clues/types.hxx>
#include <clues/utils.hxx>

namespace clues {
	class SystemCall;
	class SystemCallInfo;
	class Tracee;
}

std::ostream& operator<<(std::ostream &o, const clues::SystemCall &sc);

namespace clues {

class SystemCallItem;
using SystemCallItemPtr = SystemCallItem*;

/// Access to System Call Data
/**
 * This type stores properties that are common to all system calls:
 *
 * - the system call number.
 * - an ordered list of parameters the system call expects, represented
 *   by the abstract SystemCallItem base class.
 * - a human readable name to identify the system call.
 *
 * The stream output operator<< allows to generically output information about
 * a system call.
 **/
class CLUES_API SystemCall {
	friend std::ostream& ::operator<<(std::ostream&, const SystemCall&);
public: // types

	/// Maximum number of system call arguments on any ABI.
	static constexpr auto MAX_ARGS =
		cosmos::ptrace::SyscallInfo::EntryInfo::MAX_ARGS;

	template <typename T>
	/// SizedArray capable of holding any number of system call pars.
	using RegisterArray = cosmos::SizedArray<T, MAX_ARGS>;

	/// Array of the parameters required for a system call.
	using ParameterArray = RegisterArray<SystemCallItemPtr>;


public: // functions

	/// Instantiates a new SystemCall object with given properties.
	/**
	 * \param[in] nr
	 *	The unique well-known number of this system call.
	 **/
	SystemCall(const SystemCallNr nr);

	virtual ~SystemCall() {}

	// mark as non-copyable
	SystemCall(const SystemCall &other) = delete;
	SystemCall& operator=(const SystemCall &other) = delete;

	/// Update the stored parameter values from the given tracee.
	/**
	 * The given tracee is about to start the system call in question.
	 * Introspect the parameter values and store them in the current
	 * object's ParameterArray.
	 **/
	void setEntryInfo(const Tracee &proc, const SystemCallInfo &info);

	/// Update possible out and return parameter values from the given tracee.
	/**
	 * The given tracee just finished the system call in question.
	 * Introspect the return value and update out or in-out parameters as
	 * applicable.
	 **/
	void setExitInfo(const Tracee &proc, const SystemCallInfo &info);

	/// Returns the system call's human readable name.
	std::string_view name() const { return m_name; }
	/// Returns the number of parameters for this system call.
	size_t numPars() const { return m_pars.size(); }
	/// Returns the system call table number for this system call.
	SystemCallNr callNr() const { return m_nr; }

	/// Access to the parameters associated with this system call.
	const ParameterArray& parameters() const { return m_pars; }
	/// Access to the return value parameter associated with this system call.
	SystemCallItemPtr result() const { return hasResultValue() ? m_return : nullptr; }
	/// Access to the errno result seen for this system call.
	std::optional<ErrnoResult> error() const { return m_error; }

	bool hasOutParameter() const;

	/// Returns whether a valid return value is present.
	/**
	 * This is only the case after system call exit and if no error
	 * occurred.
	 **/
	bool hasResultValue() const {
		return m_error == std::nullopt;
	}

	/// Returns whether an error result is present.
	/**
	 * During system call entry / execution there is always an error
	 * result set to prevent invalid accesses to the return value. After
	 * system call exit an error result is present if an error occurred,
	 * a return value result otherwise.
	 **/
	bool hasErrorCode() const {
		return !hasResultValue();
	}

	/// Returns the system call ABi seen during system call entry.
	ABI abi() const {
		return m_abi;
	}

	bool is32BitEmulationABI() const {
		return is_32bit_emulation_abi(abi());
	}

	bool isNativeABI() const {
		return !is32BitEmulationABI();
	}

	/// Returns the name of the given system call or "<unknown>" if unknown.
	/**
	 * The returned string has static storage duration.
	 **/
	static const char* name(const SystemCallNr nr);

	/// Returns whether the given system call number is in a valid range.
	static bool validNr(const SystemCallNr nr);

	/// Access the current SystemCallInfo if currently processing syscall entry/exit.
	/**
	 * Access to information is intended for a couple of SystemCallItem
	 * implementation that are context dependent on parameters that have
	 * not yet been parsed (e.g. size information follows after pointer to
	 * buffer/structure during system call entry.
	 **/
	const SystemCallInfo* currentInfo() const {
		return m_info;
	}

protected: // functions

	void fillParameters(const Tracee &proc, const SystemCallInfo &info);

	/// Sets the return value system call item.
	/**
	 * A pointer to the return parameter definition for this syscall. The
	 * pointer ownership will be moved to the new SystemCall instance,
	 * i.e. it will be deleted during destruction of SystemCall. For
	 * system calls where there is no return value (exit), a synthetic
	 * parameter instance should be passed to avoid having to deal with
	 * the possibility of no return value existing.
	 **/
	void setReturnItem(SystemCallItem &ret) {
		m_return = &ret;
		m_return->setSystemCall(*this);
		if (!ret.isReturnValue()) {
			throw cosmos::RuntimeError{"added non-return-value as return item"};
		}
	}

	void addParameters() {}

	template <typename T, typename... Targs>
	void addParameters(T &par, Targs& ...rest) {
		par.setSystemCall(*this);
		m_pars.push_back(&par);
		addParameters(rest...);
	}

	template <typename... Targs>
	void setParameters(Targs& ...args) {
		m_pars.clear();
		addParameters(args...);
	}

	/*
	 * this is currently a hack to support update in the context of
	 * OldSelectArgs.
	 */
	void updateParameters(const Tracee &proc, std::initializer_list<std::reference_wrapper<SystemCallItem>> items) {
		for (SystemCallItem &item: items) {
			item.updateData(proc);
		}
	}

	/// Remove currently present parameters starting at `start_index`.
	void dropParameters(const size_t start_index = 0);

	/// Check whether a second pass needs to be made processing parameters.
	/**
	 * This function can be overridden by the actual system call
	 * implementation to perform context-sensitive evaluation of system
	 * call parameters (e.g. for `ioctl()` style system calls) upon system
	 * call entry.
	 *
	 * The implementation of this function is allowed to modify the amount
	 * and types of system call parameters and return parameter. In this
	 * case `true` must be returned to let the base class implementation
	 * reevaluate all system call parameters.
	 **/
	virtual bool check2ndPass(const Tracee &) { return false; };

	/// Perform any necessary actions before processing a new system call entry event.
	virtual void prepareNewSystemCall() {}

	/// Perform any necessary actions after completing a system call.
	virtual void postSystemCall(const Tracee &) {}

	/// Update file descriptor tracking.
	/**
	 * This function is called upon successful system call exit to track
	 * any potential new file descriptors or stop tracking of existing
	 * file descriptors.
	 *
	 * Specializations of SystemCall that create or close file descriptors
	 * need to overwrite this function and call `proc.trackFD()` or
	 * `proc.dropFD()` accordingly.
	 **/
	virtual void updateFDTracking(const Tracee &proc) { (void)proc; }

	/*
	 * these are wrappers to make use of SystemCall's friendship towards
	 * Tracee, since specializations wouldn't be allowed to call
	 * `Tracee::dropFD` etc.
	 */

	void dropFD(const Tracee &proc, const cosmos::FileNum num);

	void trackFD(const Tracee &proc, FDInfo &&info);

protected: // data

	/// The raw system call number of the system call.
	SystemCallNr m_nr;
	/// The basic name of the system call.
	const std::string_view m_name;
	/// Current system call info during entry/exit processing, nullptr otherwise.
	const SystemCallInfo *m_info = nullptr;
	/// The return value of the system call.
	SystemCallItemPtr m_return = nullptr;
	/// If the system call fails, this is the error code.
	std::optional<ErrnoResult> m_error;
	/// The array of system call parameters, if any.
	ParameterArray m_pars;
	/// The current system call ABI which is in effect.
	ABI m_abi = ABI::UNKNOWN;
};

} // end ns
