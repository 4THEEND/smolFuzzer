#include "tools.hpp"

#include <algorithm>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

#include "executor.hpp"
#include "format.hpp"
#include "oracle.hpp"

namespace
{

    // Worker 0 is the parent's slot in a fuzzing run; a VM that loads the
    // run's snapshot takes a child's slot.
    constexpr unsigned int kStandAloneId = 0;
    constexpr unsigned int kChildId = 1;

    std::unique_ptr<Executor_t> startVm(const FuzzerConfig_t &config, const ToolOptions_t &opt)
    {
        namespace fs = std::filesystem;
        std::error_code ec;
        const fs::path workdir = config.workdir;
        const fs::path snapDir = workdir / "snapshot";
        const bool haveSnap = fs::is_directory(snapDir, ec) && !fs::is_empty(snapDir, ec);
        const unsigned int id = opt.reuseSnapshot ? kChildId : kStandAloneId;

        if (opt.reuseSnapshot)
        {
            if (!haveSnap)
            {
                DebugPrint<0>("tool", "[-] --reuse-snapshot: no root snapshot in {}\n", snapDir.string());
                return nullptr;
            }
            // A copied workdir still holds the fuzzing run's control socket for
            // this slot; QEMU must be able to create a new one.
            fs::remove(workdir / fmt::format("interface_{}", id), ec);
        }
        else if (haveSnap)
        {
            DebugPrint<0>("tool",
                          "[-] {} already holds a root snapshot; a standalone VM would overwrite it.\n"
                          "    Use --reuse-snapshot on a copy of this workdir, or a fresh workdir.\n",
                          workdir.string());
            return nullptr;
        }

        configureNyx(config);
        nyx_config_set_process_role(config.nyxConf, opt.reuseSnapshot ? Child : StandAlone);
        DebugPrint<0>("tool", "{}\n", opt.reuseSnapshot
                                          ? "Loading the fuzzing run's root snapshot..."
                                          : "Starting QEMU-Nyx (waiting for the root snapshot)...");

        auto vm = std::make_unique<Executor_t>(config, id);
        if (!vm->ok())
        {
            DebugPrint<0>("tool", "[-] nyx_new failed\n");
            return nullptr;
        }
        return vm;
    }

    // A testcase the VM can take, or nothing (after saying why).
    std::optional<Input_t> loadTestcase(const std::filesystem::path &path, std::size_t maxSize)
    {
        auto data = readFile(path);
        if (!data)
            DebugPrint<0>("tool", "[-] cannot read {}\n", path.string());
        else if (data->empty() || data->size() > maxSize)
        {
            DebugPrint<0>("tool", "[-] {}: {} bytes, the payload must be 1..{} bytes\n",
                          path.string(), data->size(), maxSize);
            data.reset();
        }
        return data;
    }

    // Testcases under `path`: the file itself, or the regular files of a
    // directory without the .aux notes the fuzzer saves next to crashes.
    std::vector<std::filesystem::path> listTestcases(const std::filesystem::path &path)
    {
        std::error_code ec;
        if (!std::filesystem::is_directory(path, ec))
            return {path};
        std::vector<std::filesystem::path> out;
        for (const auto &entry : std::filesystem::directory_iterator(path, ec))
        {
            if (entry.is_regular_file(ec) && entry.path().extension() != ".aux")
                out.push_back(entry.path());
        }
        std::sort(out.begin(), out.end());
        return out;
    }

    // How the fuzzer saw the testcase end, from the name saveObjective gives it
    // ("Crash_0003_<hash>"). Nothing for other files (corpus entries, user files).
    std::optional<NyxReturnValue> expectedEnding(const std::filesystem::path &file)
    {
        const std::string name = file.filename().string();
        const std::string_view prefix = std::string_view(name).substr(0, name.find('_'));
        for (const NyxReturnValue r : {Crash, Asan, Timeout})
        {
            if (prefix == ret_name(r))
                return r;
        }
        return std::nullopt;
    }

    std::string joinEndings(const std::map<std::string, unsigned long> &endings)
    {
        std::string out;
        for (const auto &[name, n] : endings)
            out += fmt::format("{}{} x{}", out.empty() ? "" : ", ", name, n);
        return out;
    }

} // namespace

int runRepro(const FuzzerConfig_t &config, const ToolOptions_t &opt)
{
    const auto files = listTestcases(opt.input);
    if (files.empty())
    {
        DebugPrint<0>("repro", "[-] no testcase in {}\n", opt.input);
        return 1;
    }

    const std::size_t maxSize = maxInputSize(config);
    std::optional<Input_t> canary;
    if (!opt.canary.empty())
    {
        canary = loadTestcase(opt.canary, maxSize);
        if (!canary)
            return 1;
    }

    const auto vm = startVm(config, opt);
    if (!vm)
        return 1;

    const unsigned long tries = std::max(opt.tries, 1UL);

    // The canary must exit normally every time. If it does not, crashes come
    // from the VM state (snapshot or leaked state), not from the testcases.
    auto canaryOk = [&](std::string_view when)
    {
        if (!canary)
            return true;
        for (unsigned long t = 0; t < tries && !g_stop.load(std::memory_order_relaxed); ++t)
        {
            const ExecOutcome_t out = vm->exec(*canary);
            if (isFatal(out.ret))
            {
                DebugPrint<0>("repro", "[-] the VM stopped on {} while running the canary\n", ret_name(out.ret));
                return false;
            }
            if (out.ret != Normal)
            {
                DebugPrint<0>("repro",
                              "[!] canary ({}) ended in {}{}{} on run {}/{}: the VM state, not the testcases, is what crashes\n",
                              when, ret_name(out.ret), out.aux.empty() ? "" : " | ", out.aux, t + 1, tries);
                return false;
            }
        }
        return true;
    };

    if (!canaryOk("before the testcases"))
        return 1;
    if (canary)
        fmt::print("canary {} exited normally {} time(s)\n", opt.canary, tries);

    std::size_t reproduced = 0, done = 0;
    for (const auto &file : files)
    {
        if (g_stop.load(std::memory_order_relaxed))
            break;
        ++done;
        const auto data = loadTestcase(file, maxSize);
        if (!data)
            continue;

        const auto expected = expectedEnding(file);
        fmt::print("\n=== {}\n{}", file.string(), formatFor(*data).describe(*data));
        if (expected)
            fmt::print("  saved as: {}\n", ret_name(*expected));

        // What the fuzzer saw when it saved the crash, if it left a note.
        std::string savedAux;
        if (const auto saved = readFile(file.string() + ".aux"))
            savedAux.assign(saved->begin(), saved->end());

        std::map<std::string, unsigned long> endings;
        unsigned long hits = 0, abnormal = 0, ran = 0;
        for (unsigned long t = 0; t < tries && !g_stop.load(std::memory_order_relaxed); ++t)
        {
            const ExecOutcome_t out = vm->exec(*data);
            ++ran;
            fmt::print("  run {}/{}: {}{}{}{}\n", t + 1, tries, ret_name(out.ret),
                       out.aux.empty() ? "" : " | ", out.aux,
                       savedAux.empty() || out.ret == Normal
                           ? ""
                           : (out.aux == savedAux ? "  [same aux as saved]" : "  [aux differs from saved]"));
            if (isFatal(out.ret))
            {
                DebugPrint<0>("repro", "[-] the VM stopped on {}\n", ret_name(out.ret));
                return 1;
            }
            ++endings[std::string(ret_name(out.ret))];
            abnormal += out.ret != Normal;
            hits += expected ? out.ret == *expected : out.ret != Normal;
        }

        fmt::print("  => {} ({})\n",
                   hits == 0      ? "NOT reproduced"
                   : hits == ran  ? "reproduced"
                                  : "reproduced, but not every time",
                   joinEndings(endings));
        reproduced += hits != 0;

        // After a crash, check that the VM still runs a benign input cleanly.
        if (abnormal != 0 && !canaryOk(fmt::format("after {}", file.filename().string())))
            return 1;
    }

    fmt::print("\n{} of {} testcase(s) reproduced\n", reproduced, done);
    return reproduced == files.size() ? 0 : 2;
}

int runMinimize(const FuzzerConfig_t &config, const ToolOptions_t &opt)
{
    if (!opt.canary.empty())
        DebugPrint<0>("minimize", "[!] --canary is only used by --repro, ignoring it\n");

    const std::size_t maxSize = maxInputSize(config);
    auto original = loadTestcase(opt.input, maxSize);
    if (!original)
        return 1;
    const auto vm = startVm(config, opt);
    if (!vm)
        return 1;

    const unsigned long tries = std::max(opt.tries, 1UL);

    // What are we preserving? Run the original a few times: the first abnormal
    // ending is the bug, and the count tells whether it is reliable.
    const unsigned long baselineRuns = std::max(tries, 3UL);
    NyxReturnValue wantRet = Normal;
    std::string wantAux;
    unsigned long hits = 0;
    for (unsigned long t = 0; t < baselineRuns; ++t)
    {
        const ExecOutcome_t out = vm->exec(*original);
        if (isFatal(out.ret))
        {
            DebugPrint<0>("minimize", "[-] the VM stopped on {}: {}\n", ret_name(out.ret), out.aux);
            return 1;
        }
        if (out.ret == Normal)
            continue;
        if (hits == 0)
        {
            wantRet = out.ret;
            wantAux = out.aux;
        }
        hits += out.ret == wantRet && (!opt.matchAux || out.aux == wantAux);
    }
    if (hits == 0)
    {
        DebugPrint<0>("minimize", "[-] {} exited normally {} times out of {}: nothing to minimize\n",
                      opt.input, baselineRuns, baselineRuns);
        return 1;
    }
    DebugPrint<0>("minimize", "Target: {}{}{} ({}/{} runs), {} bytes\n", ret_name(wantRet),
                  wantAux.empty() ? "" : " | ", wantAux, hits, baselineRuns, original->size());
    if (hits < baselineRuns && tries < baselineRuns * 2)
        DebugPrint<0>("minimize", "[!] not reproduced every time: candidates will be wrongly rejected, consider a higher --tries\n");
    if (!opt.matchAux && (wantRet == Crash || wantRet == Asan))
        DebugPrint<0>("minimize",
                      "[!] without --match-aux any {} counts as the same bug, including one the input does not cause\n"
                      "    (e.g. a background thread hitting corrupted state): the result may shrink to nothing meaningful\n",
                      ret_name(wantRet));
    if (opt.matchAux && wantAux.empty())
        DebugPrint<0>("minimize", "[!] --match-aux with an empty aux string: it cannot tell crashes apart\n");

    // The test handed to the reducer. Verdicts are cached by content, because
    // reducers revisit candidates when they loop until nothing changes.
    std::unordered_map<uint64_t, bool> verdicts;
    unsigned long execs = 0, kept = 0;
    std::string bestAux = wantAux;
    bool fatal = false, outOfBudget = false;

    const MinimizeTest_t test = [&](std::span<const uint8_t> cand)
    {
        if (fatal || outOfBudget || g_stop.load(std::memory_order_relaxed))
            return false;
        if (cand.empty() || cand.size() > maxSize)
            return false;
        const auto [slot, isNew] = verdicts.try_emplace(fnv1a64(cand), false);
        if (!isNew)
            return slot->second;

        for (unsigned long t = 0; t < tries; ++t)
        {
            if (opt.maxExecs != 0 && execs >= opt.maxExecs)
            {
                outOfBudget = true;
                verdicts.erase(slot); // not judged
                return false;
            }
            const ExecOutcome_t out = vm->exec(cand);
            ++execs;
            if (isFatal(out.ret))
            {
                DebugPrint<0>("minimize", "[-] the VM stopped on {}: {}\n", ret_name(out.ret), out.aux);
                fatal = true;
                return false;
            }
            if (out.ret == wantRet && (!opt.matchAux || out.aux == wantAux))
            {
                slot->second = true;
                bestAux = out.aux;
                ++kept;
                DebugPrint<1>("minimize", "{} bytes still ends in {} ({} execs)\n", cand.size(), ret_name(out.ret), execs);
                return true;
            }
        }
        return false;
    };

    const InputFormat_t &format = formatFor(*original);
    const Input_t best = format.minimize(*original, test);

    if (g_stop.load(std::memory_order_relaxed))
        DebugPrint<0>("minimize", "Interrupted: keeping what was reached so far\n");
    if (outOfBudget)
        DebugPrint<0>("minimize", "Execution budget used up: keeping what was reached so far\n");

    const std::filesystem::path outPath = opt.output.empty() ? opt.input + ".min" : opt.output;
    if (!writeFile(outPath, best))
    {
        DebugPrint<0>("minimize", "[-] cannot write {}\n", outPath.string());
        return 1;
    }
    if (!bestAux.empty())
        writeFile(outPath.string() + ".aux", std::string_view(bestAux));

    fmt::print("\n{}", format.describe(best));
    DebugPrint<0>("minimize", "{} -> {} bytes in {} execs ({} reductions), written to {}\n",
                  original->size(), best.size(), execs, kept, outPath.string());
    return fatal ? 1 : 0;
}