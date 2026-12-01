#pragma once

#include <string>

#include "utils.hpp"

// Options of the two offline tools (nyxfuzz --repro / --minimize).
struct ToolOptions_t
{
    std::string input;      // testcase file (--repro also takes a directory, e.g. <workdir>/crashes)
    std::string output;     // --minimize: where to write the result, empty = <input>.min
    unsigned long tries;    // executions per testcase; when minimizing, per candidate
    bool matchAux;          // --minimize: a candidate must also end with the same aux string
    unsigned long maxExecs; // --minimize: execution budget, 0 = none
    bool reuseSnapshot;     // load the root snapshot already in config.workdir instead of building one
    std::string canary;     // --repro: benign testcase run before the testcases and after each crash, empty = none
};

// Both start one VM on config.workdir and return the process exit code.
//
// Without reuseSnapshot the workdir must be fresh: the VM boots from the
// pre-snapshot and builds a new root snapshot, so inputs that depend on the
// guest state of a fuzzing run (handles, addresses) may behave differently.
// The tools refuse a workdir that already holds a root snapshot rather than
// overwrite it.
//
// With reuseSnapshot the VM loads <workdir>/snapshot/, the root snapshot the
// fuzzing run's agents used. Point it at a COPY of the run's workdir.

// Runs each testcase from the root snapshot, prints what it contains and how
// every execution ended. A run counts as a reproduction when it ends the way
// the file name says (e.g. "Crash_0003_..."), or in any abnormal way for
// files without that prefix.
// 0 = every testcase reproduced at least once, 2 = at least one never did,
// 1 = could not run (VM error, or the canary does not exit normally).
int runRepro(const FuzzerConfig_t &config, const ToolOptions_t &opt);

// Reduces a testcase to a smaller, simpler one that ends the same way.
// 0 = result written, 1 = could not run or the testcase does not reproduce.
int runMinimize(const FuzzerConfig_t &config, const ToolOptions_t &opt);