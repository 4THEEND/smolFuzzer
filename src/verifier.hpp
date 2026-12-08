#pragma once

#include <atomic>
#include <memory>
#include <optional>

#include "corpus.hpp"
#include "executor.hpp"
#include "utils.hpp"

using CorpusPtr = std::shared_ptr<Corpus_t>;

// One extra VM on the fuzzing run's root snapshot that does no fuzzing: it
// re-runs every crash an agent reports and tells the corpus whether it
// reproduces. The canary (config.canary) is qualified on it at startup and
// run after every candidate, so its own verdicts stay trustworthy.
class Verifier_t
{
public:
    // firstId: first libnyx worker id it may use (after every agent's id).
    Verifier_t(CorpusPtr corpus, const FuzzerConfig_t &config, unsigned int firstId);

    Verifier_t(const Verifier_t &) = delete;
    Verifier_t &operator=(const Verifier_t &) = delete;

    bool ok() const { return Exec_.has_value(); }
    // The VM started, but the canary did not always exit normally on it.
    bool canaryRejected() const { return CanaryRejected_; }

    void run();
    void requestStop() { Stop_.store(true, std::memory_order_release); }

private:
    bool startVm(); // a new VM on the next unused worker id
    bool canaryOk();
    bool qualifyCanary(unsigned runs);

    static constexpr unsigned kMaxRestarts = 3;
    static constexpr unsigned kQualifyRuns = 20;

    FuzzerConfig_t Config_;
    CorpusPtr Corpus_;
    std::optional<Executor_t> Exec_;
    unsigned int NextId_;
    unsigned int Restarts_ = 0;
    bool CanaryRejected_ = false;
    std::atomic<bool> Stop_{false};
};