#pragma once

#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "agent.hpp"
#include "corpus.hpp"
#include "utils.hpp"
#include "verifier.hpp"

class Master_t
{
public:
    Master_t(const FuzzerConfig_t &conf);
    void run();

private:
    void printStats(std::chrono::steady_clock::time_point start) const;

    // Coverage dumps in <workdir>/coverage/:
    //   bitmap, crash_bitmap  latest coverage maps (see CoverageSnapshot_t), raw bytes
    //   history/bitmap_<s>    the map at <s> seconds into the run, kept only when it grew
    //   plot.csv              one line per dump: progress of the campaign over time
    bool initCoverageDir();
    void dumpCoverage(std::chrono::steady_clock::time_point start);

    FuzzerConfig_t Config_;
    std::filesystem::path CovDir_; // empty = no dumps
    std::size_t LastCovBits_ = 0;  // bucket bits in the last history snapshot
    CorpusPtr Corpus_;
    std::vector<std::unique_ptr<Agent_t>> Agents_;
    std::unique_ptr<Verifier_t> Verifier_;
};