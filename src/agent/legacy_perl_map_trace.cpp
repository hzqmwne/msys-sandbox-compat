#include "legacy_perl_map_trace.h"
#include "msys_sandbox_compat/pe_view.h"
#include <intrin.h>

using namespace msys_sandbox_compat;

namespace {

class TraceLine {
  public:
    void text(const char *value) {
        while (*value && length_ < sizeof(data_) - 1)
            data_[length_++] = *value++;
    }

    void number(const char *key, ULONG_PTR value) {
        text(" ");
        text(key);
        text("=0x");
        constexpr char digits[] = "0123456789abcdef";
        unsigned shift = 60;
        while (shift && !(value >> shift))
            shift -= 4;
        for (;;) {
            if (length_ < sizeof(data_) - 1)
                data_[length_++] = digits[(value >> shift) & 15];
            if (!shift)
                break;
            shift -= 4;
        }
    }

    void pointer(const char *key, const void *value) {
        number(key, reinterpret_cast<uintptr_t>(value));
    }

    void status(const char *key, NTSTATUS value) {
        number(key, static_cast<ULONG>(value));
    }

    void args(const char *phase, const LegacyPerlMapTrace::Attempt &value) {
        text(" ");
        text(phase);
        number("base", value.address);
        number("size", value.size);
        number("offset", value.offset);
        if (value.address_read < 0)
            status("base_read", value.address_read);
        if (value.size_read < 0)
            status("size_read", value.size_read);
        if (value.offset_read < 0)
            status("offset_read", value.offset_read);
    }

    void vad(const char *phase, const LegacyPerlMapTrace::Vad &sample) {
        text(" ");
        text(phase);
        number("qpc", sample.time.QuadPart);
        status("query", sample.status);
        for (unsigned i = 0; i < sample.count; ++i) {
            const auto &region = sample.regions[i];
            text(" [");
            pointer("base", region.BaseAddress);
            pointer("allocation", region.AllocationBase);
            number("bytes", region.RegionSize);
            number("state", region.State);
            number("type", region.Type);
            number("protect", region.Protect);
            number("allocation_protect", region.AllocationProtect);
            text(" ]");
        }
    }

    void write(const AgentState &state) {
        data_[length_++] = '\n';
        const auto parameters = *reinterpret_cast<BYTE **>(current_peb() + 0x20);
        const auto error = *reinterpret_cast<HANDLE *>(parameters + 0x30);
        IO_STATUS_BLOCK io{};
        state.api.write_file(error, nullptr, nullptr, nullptr, &io, data_,
                             static_cast<ULONG>(length_), nullptr, nullptr);
    }

  private:
    char data_[3456];
    size_t length_ = 0;
};

__declspec(noinline) void mapped_name(const NativeApi &api, TraceLine &line, const char *key,
                                      uintptr_t address, const MEMORY_BASIC_INFORMATION *expected = nullptr) {
    const auto self = current_process();
    const auto at = reinterpret_cast<void *>(address);
    if (expected) {
        MEMORY_BASIC_INFORMATION current{};
        const auto status = api.query_memory(self, at, 0, &current, sizeof(current), nullptr);
        if (status < 0 || current.AllocationBase != expected->AllocationBase ||
            current.State != expected->State || current.Type != expected->Type) {
            line.text(" occupant_vad_changed");
            return;
        }
    }

    struct MappedName {
        UNICODE_STRING name;
        wchar_t text[384];
    } result{};
    const auto status = api.query_memory(self, at, 2, &result, sizeof(result), nullptr);
    line.text(" ");
    line.text(key);
    const auto start = reinterpret_cast<uintptr_t>(result.name.Buffer);
    const auto first = reinterpret_cast<uintptr_t>(result.text);
    if (status < 0 || start < first || start - first > sizeof(result.text) ||
        start % alignof(wchar_t) || result.name.Length % sizeof(wchar_t) ||
        result.name.Length > sizeof(result.text) - (start - first)) {
        line.status("name_query", status);
        return;
    }

    const auto count = result.name.Length / sizeof(wchar_t);
    unsigned filename = 0;
    for (unsigned i = 0; i < count; ++i)
        if (result.name.Buffer[i] == L'\\')
            filename = i + 1;
    line.text("=");
    for (auto i = filename; i < count && i - filename < 96; ++i) {
        const auto c = result.name.Buffer[i];
        const char escaped[] = {c > 0x20 && c <= 0x7e ? static_cast<char>(c) : '?', 0};
        line.text(escaped);
    }
}

} // namespace

#if defined(MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS) && defined(MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF)
void report_handoff_lock(const AgentState &state, const char *site, const char *event,
                         const void *caller, uintptr_t handoff) {
    static volatile LONG count;
    auto previous = ReadAcquire(&count);
    for (;;) {
        if (previous >= 4096)
            return;
        const auto observed = _InterlockedCompareExchange(&count, previous + 1, previous);
        if (observed == previous)
            break;
        previous = observed;
    }
    TraceLine line;
    line.text("[legacy-perl-guard] ");
    line.text(site);
    line.text(" ");
    line.text(event);
    line.pointer("pid", NtReadCurrentTebPVOID(0x40));
    line.pointer("tid", NtReadCurrentTebPVOID(0x48));
    line.pointer("caller", caller);
    line.number("ntdll", state.ntdll_base);
    line.number("gate_seq", static_cast<ULONG>(ReadAcquire(&state.local.diagnostic_placeholders.address_gate.sequence)));
    line.number("qpc", legacy_map_time(state.api).QuadPart);
    if (handoff) {
        MEMORY_BASIC_INFORMATION vad{};
        const auto status = state.api.query_memory(current_process(), reinterpret_cast<void *>(handoff),
                                                   0, &vad, sizeof(vad), nullptr);
        line.number("outer_base", handoff);
        line.status("vad_status", status);
        line.number("vad_state", vad.State);
        line.number("vad_type", vad.Type);
        line.pointer("vad_allocation", vad.AllocationBase);
    }
    line.write(state);
}
#endif

#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
void report_handoff_wait(const AgentState &state, const char *site, const void *caller,
                         bool writer, const PlaceholderAddressGate &snapshot, uintptr_t allocation_base,
                         SIZE_T allocation_size, ULONG allocation_type) {
    TraceLine line;
    line.text("[placeholder-wait] ");
    line.text(site);
    line.pointer("pid", NtReadCurrentTebPVOID(0x40));
    line.pointer("tid", NtReadCurrentTebPVOID(0x48));
    line.pointer("caller", caller);
    line.number("ntdll", state.ntdll_base);
    line.number("request_exclusive", writer);
    line.number("writer_tid", snapshot.writer_thread);
    if (snapshot.writer_site) {
        line.text(" writer_site=");
        line.text(snapshot.writer_site);
        line.pointer("writer_caller", snapshot.writer_caller);
    }
    line.number("readers", snapshot.readers);
    line.number("generation", snapshot.generation);
    line.number("range_begin", snapshot.range.begin);
    line.number("range_end", snapshot.range.end);
    line.number("expected_type", snapshot.expected_type);
    line.number("release_syscall", snapshot.release_syscall);
    line.number("bounded_hole", snapshot.bounded_hole);
    line.number("released", snapshot.released);
    line.number("range_occupied", snapshot.range_occupied);
    line.number("qpc", legacy_map_time(state.api).QuadPart);
    if (allocation_type) {
        line.number("allocation_type", allocation_type);
        line.number("allocation_base", allocation_base);
        line.number("allocation_bytes", allocation_size);
    }
    if (snapshot.range.begin) {
        MEMORY_BASIC_INFORMATION vad{};
        const auto status = state.api.query_memory(current_process(),
            reinterpret_cast<const void *>(snapshot.range.begin), 0, &vad, sizeof(vad), nullptr);
        line.status("vad_status", status);
        line.number("vad_state", vad.State);
        line.number("vad_type", vad.Type);
        line.pointer("vad_allocation", vad.AllocationBase);
        line.number("vad_bytes", vad.RegionSize);
    }
    if (caller)
        mapped_name(state.api, line, "caller_image", reinterpret_cast<uintptr_t>(caller));
    line.write(state);
}
#endif

#ifdef MSYS_SANDBOX_COMPAT_LOADER_CENSUS
ULONG *loader_threads_parameter() {
    // Diagnostic only. This field is outside the public SDK definition.
    static_assert(sizeof(void *) == 8);
    constexpr size_t loader_threads_offset = 0x40c;
    auto *parameters = *reinterpret_cast<BYTE **>(current_peb() + 0x20);
    if (!parameters)
        return nullptr;
    const auto length = reinterpret_cast<const ULONG *>(parameters)[1];
    if (length < loader_threads_offset + sizeof(ULONG))
        return nullptr;
    return reinterpret_cast<ULONG *>(parameters + loader_threads_offset);
}

ULONG count_loader_threads(const NativeApi &api) {
    constexpr NTSTATUS no_more_entries = static_cast<NTSTATUS>(0x8000001a);
    if (!api.next_thread)
        return 0xffffffffu;
    HANDLE previous = nullptr;
    for (ULONG count = 0; count < 32; ++count) {
        HANDLE thread = nullptr;
        const auto status = api.next_thread(current_process(), previous, THREAD_QUERY_INFORMATION, 0, 0, &thread);
        if (previous)
            api.close(previous);
        if (status < 0)
            return status == no_more_entries ? count : 0xffffffffu;
        previous = thread;
    }
    api.close(previous);
    return 0xffffffffu;
}
#endif

void report_exe_occupancy(const AgentState &state, HANDLE process, uintptr_t image_base, const char *phase) {
    if (!image_base)
        return;
    MEMORY_BASIC_INFORMATION region{};
    if (state.api.query_memory(process, reinterpret_cast<void *>(image_base), 0,
                               &region, sizeof(region), nullptr) < 0 || region.Type != MEM_PRIVATE)
        return;
    PROCESS_BASIC_INFORMATION basic{};
    if (state.api.query_process(process, ProcessBasicInformation, &basic, sizeof(basic), nullptr) < 0)
        return;
    TraceLine line;
    line.text("[fork-exe-vad] ");
    line.text(phase);
    line.number("pid", basic.UniqueProcessId);
    line.number("requested", image_base);
    line.pointer("allocation", region.AllocationBase);
    line.number("bytes", region.RegionSize);
    line.number("state", region.State);
    line.number("protect", region.Protect);
    line.number("allocation_protect", region.AllocationProtect);
    line.pointer("peb", basic.PebBaseAddress);
    if (process == current_process()) {
        line.pointer("stack_base", NtReadCurrentTebPVOID(0x08));
        line.pointer("stack_limit", NtReadCurrentTebPVOID(0x10));
        line.pointer("payload", state.payloads[0].bytes);
        line.number("agent", state.self_base);
    }
    line.write(state);
}

LARGE_INTEGER legacy_map_time(const NativeApi &api) {
    LARGE_INTEGER counter{};
    api.query_performance_counter(&counter, nullptr);
    return counter;
}

void legacy_map_vad(const NativeApi &api, LegacyPerlMapTrace::Vad &vad) {
    vad.time = legacy_map_time(api);
    constexpr auto end = legacy_perl_base + legacy_perl_image_size;
    for (auto address = legacy_perl_base; address < end;) {
        if (vad.count == vad.capacity) {
            vad.status = status_buffer_too_small;
            return;
        }
        auto &region = vad.regions[vad.count];
        vad.status = api.query_memory(current_process(), reinterpret_cast<void *>(address),
                                      0, &region, sizeof(region), nullptr);
        if (vad.status < 0)
            return;

        ++vad.count;
        const auto start = reinterpret_cast<uintptr_t>(region.BaseAddress);
        if (start > address || region.RegionSize <= address - start ||
            region.RegionSize > UINTPTR_MAX - start) {
            vad.status = status_unsuccessful;
            return;
        }
        address = start + region.RegionSize;
    }
}

void legacy_map_args(const NativeApi &api, LegacyPerlMapTrace::Attempt &args, PVOID *base,
                     PSIZE_T size, PLARGE_INTEGER offset) {
    const auto self = current_process();
    args.address_read = api.read(self, base, &args.address, sizeof(args.address), nullptr);
    args.size_read = api.read(self, size, &args.size, sizeof(args.size), nullptr);
    if (offset)
        args.offset_read = api.read(self, offset, &args.offset, sizeof(args.offset), nullptr);
}

#if defined(_M_ARM64EC) && defined(MSYS_SANDBOX_COMPAT_LOADER_CENSUS)
// Check the ABI of the EC loader's five observed samples in the live view.
// Keep raw addresses and function bytes out of the trace. No loader writes.
__declspec(noinline) void report_sample_abi(const AgentState &state, TraceLine &line,
                                            uintptr_t base, ULONG size) {
    const PeView image(reinterpret_cast<const void *>(base), size);
    if (image.abi() != ImageAbi::arm64ec)
        return;
    // This table belongs to the same matched EC loader as the snapshot below.
    constexpr ULONG table_rva = 0x320f60;
    uintptr_t targets[5]{};
    SIZE_T received = 0;
    if (state.api.read(current_process(), reinterpret_cast<const void *>(base + table_rva),
                       targets, sizeof(targets), &received) < 0 || received != sizeof(targets))
        return;
    const char *const names[] = {"NtOpenFile", "NtCreateSection", "NtQueryAttributesFile",
                                 "NtOpenSection", "NtMapViewOfSection"};
    unsigned x64 = 0, ec = 0, exports = 0, redirects = 0;
    for (unsigned i = 0; i < 5; ++i) {
        if (targets[i] < base || targets[i] - base >= size)
            return;
        const auto rva = static_cast<ULONG>(targets[i] - base);
        const auto abi = image.code_at(rva, base);
        x64 += abi == ImageAbi::x64;
        ec += abi == ImageAbi::arm64ec;
        const auto exported = image.exported_rva(names[i]);
        if (!exported || exported != rva)
            continue;
        ++exports;
        const auto destination = image.entry_rva(names[i], base, ImageAbi::arm64ec);
        if (abi == ImageAbi::x64 && destination && destination != exported &&
            image.code_at(destination, base) == ImageAbi::arm64ec)
            ++redirects;
    }
    line.number("sample_x64", x64);
    line.number("sample_ec", ec);
    line.number("sample_exports", exports);
    line.number("sample_ec_redirects", redirects);
    const auto map = image.entry_rva("NtMapViewOfSection", base, ImageAbi::arm64ec);
    const auto actual = state.hooks[static_cast<size_t>(HookId::map_view)].target;
    line.number("map_target_is_ec", map && actual == base + map);
    line.number("map_sample_is_export", targets[4] == base + image.exported_rva("NtMapViewOfSection"));
}
#endif

#ifdef MSYS_SANDBOX_COMPAT_LOADER_CENSUS
// Observation only, after the map. Identify the in-memory image by CodeView
// before interpreting private loader state from the matching public PDB.
__declspec(noinline) void report_loader_policy(const AgentState &state, TraceLine &line,
                                              const void *caller) {
    MEMORY_BASIC_INFORMATION region{};
    const auto &api = state.api;
    if (api.query_memory(current_process(), const_cast<void *>(caller), 0, &region,
                         sizeof(region), nullptr) < 0 || region.Type != MEM_IMAGE)
        return;
    const auto base = reinterpret_cast<uintptr_t>(region.AllocationBase);
    auto read = [&](ULONG rva, auto &value) {
        SIZE_T received = 0;
        return api.read(current_process(), reinterpret_cast<void *>(base + rva), &value,
                        sizeof(value), &received) >= 0 && received == sizeof(value);
    };
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 pe{};
    if (!read(0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
        !read(static_cast<ULONG>(dos.e_lfanew), pe) || pe.Signature != IMAGE_NT_SIGNATURE)
        return;
    const auto &directory = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    for (ULONG i = 0; i < directory.Size / sizeof(IMAGE_DEBUG_DIRECTORY) && i < 32; ++i) {
        IMAGE_DEBUG_DIRECTORY entry{};
        ULONG cv[6]{};
        if (!read(directory.VirtualAddress + i * static_cast<ULONG>(sizeof(entry)), entry) ||
            entry.Type != IMAGE_DEBUG_TYPE_CODEVIEW || entry.SizeOfData < sizeof(cv) ||
            !read(entry.AddressOfRawData, cv) || cv[0] != 0x53445352)
            continue;
        line.number("policy_stamp", pe.FileHeader.TimeDateStamp);
        line.number("pdb_id", cv[1]);
        ULONG flag = 0, pool = 0, work = 0, snapshot = 0;
        if (cv[1] == 0xec74ebf2 && cv[2] == 0x6c9f1605 && cv[3] == 0xed762167 &&
            cv[4] == 0x6ba07698 && cv[5] == 1) {
            // ARM64X has two loaders. Use the data referenced by the EC
            // #LdrpEnableParallelLoading on the observed factory stack.
            if (pe.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
                return;
            flag = 0x39f980;
            pool = 0x399a28;
            work = 0x39f908;
            snapshot = 0x395430;
#if defined(_M_ARM64EC)
            report_sample_abi(state, line, base, pe.OptionalHeader.SizeOfImage);
#endif
        } else if (cv[1] == 0x803c635f && cv[2] == 0x456c6be3 && cv[3] == 0x4d7af01f &&
                   cv[4] == 0x6ef23d2e && cv[5] == 1) {
            flag = 0x1d7660;
            pool = 0x1d7610;
            work = 0x1d76a0;
            snapshot = 0x1d3020;
        } else {
            return;
        }
        BYTE detour = 0;
        uintptr_t thread_pool = 0, map_work = 0;
        if (read(flag, detour) && read(pool, thread_pool) && read(work, map_work)) {
            line.number("detour_exist", detour);
            line.number("loader_pool", thread_pool != 0);
            line.number("map_work", map_work != 0);
            // Report only aggregate capture progress, never function bytes.
            struct Sample { ULONG64 low, high; } samples[5]{};
            if (read(snapshot, samples)) {
                unsigned captured = 0;
                for (const auto &sample : samples)
                    captured += (sample.low || sample.high) ? 1u : 0u;
                line.number("loader_samples", captured);
            }
        }
        return;
    }
}
#endif

void report_legacy_perl_map(const AgentState &state, const LegacyPerlMapTrace &trace) {
    TraceLine line;
    line.text("[legacy-perl-map]");
    line.pointer("pid", NtReadCurrentTebPVOID(0x40));
    line.pointer("tid", NtReadCurrentTebPVOID(0x48));
    PROCESS_BASIC_INFORMATION process_info{};
    const auto process_status = state.api.query_process(current_process(), ProcessBasicInformation,
                                                        &process_info, sizeof(process_info), nullptr);
    if (process_status >= 0)
        line.pointer("parent_pid", process_info.Reserved3);
    line.pointer("caller", trace.caller);
    line.number("ntdll", state.ntdll_base);
    line.pointer("section", trace.section);
    line.pointer("process", trace.process);
    line.pointer("base_ptr", trace.base_pointer);
    line.pointer("size_ptr", trace.size_pointer);
    line.pointer("offset_ptr", trace.offset_pointer);
    line.number("zero", trace.zero);
    line.number("commit", trace.commit);
    line.number("inherit", trace.inherit);
    line.number("allocation", trace.allocation);
    line.number("protection", trace.protection);
    line.number("forced", trace.forced);
#ifdef MSYS_SANDBOX_COMPAT_LOADER_CENSUS
    const auto *loader_threads = loader_threads_parameter();
    line.number("loader_threads", loader_threads ? *loader_threads : 0xffffffffu);
    line.number("threads_before", trace.threads_before);
    line.number("threads_after", trace.threads_after);
    report_loader_policy(state, line, trace.caller);
#endif
    if (trace.extended) {
        line.number("map_ex", 1);
        line.number("extended_count", trace.extended_count);
    }
    if (trace.exclusive_acquired.QuadPart) {
        line.number("exclusive_wait", trace.exclusive_wait.QuadPart);
        line.number("exclusive_acquired", trace.exclusive_acquired.QuadPart);
        line.number("image_ready_before_return", trace.image_ready_before_return);
    }
    const auto &local = state.local.diagnostic_placeholders;
    line.status("full_reserve", local.legacy_full_reservation_status);
    line.number("initial_owner_begin", local.legacy_initial_owner.begin);
    line.number("initial_owner_end", local.legacy_initial_owner.end);
    line.args("fixed_input", trace.input);
    line.status("first_status", trace.fixed_status);
    line.number("enter", trace.fixed_enter.QuadPart);
    line.number("return", trace.fixed_return.QuadPart);
    line.args("first_output", trace.fixed_output);
    if (trace.fixed_status < 0 && trace.forced)
        line.status("restore_status", trace.restore_status);
    if (trace.retried) {
        line.args("retry_input", trace.retry_input);
        line.status("retry_status", trace.retry_status);
        line.number("enter", trace.retry_enter.QuadPart);
        line.number("return", trace.retry_return.QuadPart);
        line.args("retry_output", trace.retry_output);
    }

    const auto &output = trace.retried ? trace.retry_output : trace.fixed_output;
    const auto status = trace.retried ? trace.retry_status : trace.fixed_status;
    if (status >= 0 && output.address_read >= 0 && output.address)
        mapped_name(state.api, line, "mapped_file", output.address);

    line.vad("before", trace.before);
    const auto recorded = trace.handoff_count < trace.handoff_capacity
        ? trace.handoff_count : trace.handoff_capacity;
    for (unsigned i = 0; i < recorded; ++i) {
        const auto &step = trace.handoff[i];
        line.text(" ");
        line.text(step.operation);
        line.number("owner_begin", step.owner.begin);
        line.number("owner_end", step.owner.end);
        line.number("cut_begin", step.cut.begin);
        line.number("cut_end", step.cut.end);
        line.status("status", step.status);
        line.number("qpc", step.time.QuadPart);
    }
    line.number("handoff_steps", trace.handoff_count);
    if (!trace.exclusive_acquired.QuadPart)
        line.vad("after_handoff", trace.after_handoff);
    if (trace.fixed_status < 0) {
        line.vad("after_failure", trace.after_failure);
        for (unsigned i = 0; i < trace.after_failure.count; ++i) {
            const auto &region = trace.after_failure.regions[i];
            const auto start = reinterpret_cast<uintptr_t>(region.BaseAddress);
            if (region.Type == MEM_IMAGE || region.Type == MEM_MAPPED)
                mapped_name(state.api, line, "occupant_file_later",
                            start < legacy_perl_base ? legacy_perl_base : start, &region);
        }
    }
    if (trace.occupant_end) {
        line.number("occupant_end", trace.occupant_end);
        line.status("stack_enum_status", trace.stack_enum_status);
        line.number("stack_tid", trace.stack_tid);
        if (trace.stack_tid) {
            line.number("stack_teb", trace.stack_teb);
            line.number("stack_base", trace.stack_base);
            line.number("stack_limit", trace.stack_limit);
            line.status("stack_times_status", trace.stack_times_status);
            line.number("stack_created_filetime", trace.stack_created);
            line.status("stack_start_status", trace.stack_start_status);
            line.number("stack_start", trace.stack_start);
            if (trace.stack_start_status >= 0 && trace.stack_start)
                mapped_name(state.api, line, "stack_entry_image", trace.stack_start);
        }
    }
    line.text(" end");
    line.write(state);
}

namespace {

#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
void begin_worker_record(TraceLine &line, const char *operation, HANDLE factory, const void *caller) {
    line.text("[legacy-perl-worker] ");
    line.text(operation);
    line.pointer("pid", NtReadCurrentTebPVOID(0x40));
    line.pointer("tid", NtReadCurrentTebPVOID(0x48));
    line.pointer("factory", factory);
    line.pointer("caller", caller);
}
#endif

struct WorkerCaller {
    PVOID frames[14];

    __declspec(noinline) void capture(AgentState &state) {
        register_unwind();
        if (state.api.capture_worker_stack(1, ARRAYSIZE(frames), frames, nullptr))
            return;
#if defined(_M_ARM64) || defined(_M_ARM64EC)
        struct Frame { uintptr_t previous; PVOID link; };
        auto address = static_cast<uintptr_t>(__getReg(29));
        const auto low = reinterpret_cast<uintptr_t>(NtReadCurrentTebPVOID(offsetof(NT_TIB, StackLimit)));
        const auto high = reinterpret_cast<uintptr_t>(NtReadCurrentTebPVOID(offsetof(NT_TIB, StackBase)));
        for (size_t i = 0; i < ARRAYSIZE(frames) && high > low && address >= low && address < high &&
                           high - address >= sizeof(Frame) && !(address & 15); ++i) {
            Frame frame{};
            if (state.api.read(current_process(), reinterpret_cast<void *>(address), &frame,
                               sizeof(frame), nullptr) < 0 || !frame.link)
                break;
            frames[i] = frame.link;
            if (frame.previous <= address)
                break;
            address = frame.previous;
        }
#endif
    }

    void report(const AgentState &state, TraceLine &line, const void *caller) const {
        MEMORY_BASIC_INFORMATION region{};
        if (state.api.query_memory(current_process(), caller, 0, &region, sizeof(region), nullptr) >= 0)
            line.pointer("caller_image_base", region.AllocationBase);
        for (const auto frame : frames) {
            if (!frame)
                break;
            line.pointer("frame", frame);
        }
    }
};

void report_codeview(const NativeApi &api, TraceLine &line, uintptr_t image) {
    if (!image)
        return;
    auto read = [&](ULONG rva, auto &value) {
        SIZE_T received = 0;
        return api.read(current_process(), reinterpret_cast<void *>(image + rva), &value,
                        sizeof(value), &received) >= 0 && received == sizeof(value);
    };
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 pe{};
    if (!read(0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
        !read(static_cast<ULONG>(dos.e_lfanew), pe) || pe.Signature != IMAGE_NT_SIGNATURE ||
        pe.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG)
        return;
    line.number("stamp", pe.FileHeader.TimeDateStamp);
    line.number("image_size", pe.OptionalHeader.SizeOfImage);
    const auto &directory = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    for (ULONG i = 0; i < directory.Size / sizeof(IMAGE_DEBUG_DIRECTORY) && i < 32; ++i) {
        IMAGE_DEBUG_DIRECTORY entry{};
        ULONG cv[6]{};
        if (!read(directory.VirtualAddress + i * static_cast<ULONG>(sizeof(entry)), entry) ||
            entry.Type != IMAGE_DEBUG_TYPE_CODEVIEW || entry.SizeOfData < sizeof(cv) ||
            !read(entry.AddressOfRawData, cv) || cv[0] != 0x53445352)
            continue;
        line.number("cv_guid_word1", cv[1]);
        line.number("cv_guid_word2", cv[2]);
        line.number("cv_guid_word3", cv[3]);
        line.number("cv_guid_word4", cv[4]);
        line.number("cv_age", cv[5]);
        return;
    }
}
} // namespace

__declspec(noinline) void report_xtajit_create(AgentState &state, const void *caller, const void *entry) {
    const auto &api = state.api;
    MEMORY_BASIC_INFORMATION image{};
    if (api.query_memory(current_process(), caller, 0, &image, sizeof(image), nullptr) < 0 ||
        image.Type != MEM_IMAGE)
        return;
    const auto image_base = reinterpret_cast<uintptr_t>(image.AllocationBase);
    if (reinterpret_cast<uintptr_t>(caller) != image_base + 0x115074 ||
        reinterpret_cast<uintptr_t>(entry) != image_base + 0x33790)
        return;

    WorkerCaller stack{};
    stack.capture(state);
    TraceLine line;
    line.text("[jit-create]");
    line.pointer("pid", NtReadCurrentTebPVOID(0x40));
    line.pointer("tid", NtReadCurrentTebPVOID(0x48));
    line.number("qpc", legacy_map_time(api).QuadPart);
    line.pointer("caller", caller);
    line.pointer("entry", entry);
    line.number("ntdll_base", state.ntdll_base);
    line.number("xta_base", image_base);
    mapped_name(api, line, "caller_image", reinterpret_cast<uintptr_t>(caller));
    line.text(" ntdll");
    report_codeview(api, line, state.ntdll_base);
    line.text(" xtajit64se");
    report_codeview(api, line, image_base);
    for (const auto frame : stack.frames) {
        if (!frame)
            break;
        line.text(" [");
        line.pointer("pc", frame);
        MEMORY_BASIC_INFORMATION region{};
        if (api.query_memory(current_process(), frame, 0, &region, sizeof(region), nullptr) >= 0 &&
            region.Type == MEM_IMAGE) {
            const auto pc = reinterpret_cast<uintptr_t>(frame);
            line.number("rva", pc - reinterpret_cast<uintptr_t>(region.AllocationBase));
            mapped_name(api, line, "image", pc);
        }
        line.text(" ]");
    }
    line.write(state);
}

__declspec(noinline) void report_low_fixed_map(const AgentState &state, uintptr_t requested,
                                              const PVOID *result, NTSTATUS status) {
    const auto &api = state.api;
    TraceLine line;
    line.text("[jit-fixed-map]");
    line.pointer("pid", NtReadCurrentTebPVOID(0x40));
    line.pointer("tid", NtReadCurrentTebPVOID(0x48));
    line.number("qpc", legacy_map_time(api).QuadPart);
    line.number("requested", requested);
    line.status("status", status);
    uintptr_t mapped = 0;
    if (status >= 0 && api.read(current_process(), result, &mapped, sizeof(mapped), nullptr) >= 0) {
        line.number("mapped", mapped);
        mapped_name(api, line, "image", mapped);
    }
    line.write(state);
}

#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_legacy_create_factory(
    PHANDLE factory, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes, HANDLE completion,
    HANDLE process, PVOID start, PVOID parameter, ULONG max_threads, SIZE_T stack_reserve,
    SIZE_T stack_commit) {
    auto &state = g_agent_state;
    const auto caller = _ReturnAddress();
    const auto enter = legacy_map_time(state.api);
    const auto status = state.api.create_worker_factory(factory, access, attributes, completion,
        process, start, parameter, max_threads, stack_reserve, stack_commit);
    const auto returned = legacy_map_time(state.api);
    HANDLE handle = nullptr;
    if (status >= 0)
        state.api.read(current_process(), factory, &handle, sizeof(handle), nullptr);
    WorkerCaller frames{};
    frames.capture(state);
    TraceLine line;
    begin_worker_record(line, "create", handle, caller);
    line.pointer("process", process);
    line.pointer("entry", start);
    line.pointer("parameter", parameter);
    line.number("reserve", stack_reserve);
    line.number("commit", stack_commit);
    line.number("maximum", max_threads);
    line.status("status", status);
    line.number("enter", enter.QuadPart);
    line.number("return", returned.QuadPart);
    frames.report(state, line, caller);
    line.write(state);
    return status;
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_legacy_set_factory(
    HANDLE factory, ULONG info, const void *data, ULONG length) {
    auto &state = g_agent_state;
    if (info != 3 && info != 4 && info != 5)
        return state.api.set_worker_factory(factory, info, data, length);
    const auto caller = _ReturnAddress();
    ULONG value = 0;
    auto read = status_not_supported;
    if (length == sizeof(value))
        read = state.api.read(current_process(), data, &value, sizeof(value), nullptr);
    const auto enter = legacy_map_time(state.api);
    const auto status = state.api.set_worker_factory(factory, info, data, length);
    const auto returned = legacy_map_time(state.api);
    WorkerCaller frames{};
    frames.capture(state);
    TraceLine line;
    begin_worker_record(line, "set", factory, caller);
    line.number("class", info);
    line.number("value", value);
    line.status("value_read", read);
    line.number("enter", enter.QuadPart);
    line.number("return", returned.QuadPart);
    line.status("status", status);
    frames.report(state, line, caller);
    line.write(state);
    return status;
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_legacy_wait_factory(
    HANDLE factory, void *packets, ULONG count, PULONG returned, void *deferred) {
    auto &state = g_agent_state;
    const auto tid = static_cast<LONG>(reinterpret_cast<uintptr_t>(NtReadCurrentTebPVOID(0x48)));
    for (auto &slot : state.local.legacy_worker_tids) {
        const auto previous = _InterlockedCompareExchange(&slot, tid, 0);
        if (previous == tid)
            break;
        if (!previous) {
            const auto now = legacy_map_time(state.api);
            TraceLine line;
            begin_worker_record(line, "first_wait", factory, _ReturnAddress());
            line.number("qpc", now.QuadPart);
            line.pointer("stack_base", NtReadCurrentTebPVOID(offsetof(NT_TIB, StackBase)));
            line.pointer("stack_limit", NtReadCurrentTebPVOID(offsetof(NT_TIB, StackLimit)));
            line.write(state);
            break;
        }
    }
    return state.api.wait_worker_factory(factory, packets, count, returned, deferred);
}
#endif
