#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "oracle.hpp"
#include "utils.hpp"

// Shared by all agents.
class Corpus_t
{
public:
    struct Stats_t
    {
        uint64_t execs;
        std::size_t entries;
        uint64_t objectives;  // confirmed (or saved directly when there is no verifier)
        uint64_t unconfirmed; // rejected by the verifier
        std::size_t pending;  // waiting for the verifier
    };

    // A crash waiting for the verifier.
    struct Candidate_t
    {
        Input_t input;
        NyxReturnValue ret;
        std::string aux;
        unsigned int agentId;
        uint64_t hash;
    };

    static constexpr std::size_t kMaxAgents = 256;

    Corpus_t(std::unique_ptr<Oracle_t> oracle, std::size_t maxInputSize);

    // Must be called before agents start (creates <root>/corpus and <root>/crashes/...).
    void enablePersistence(const std::filesystem::path &root);
    std::size_t loadSeeds(const std::filesystem::path &dir);

    // Returns false if the input was a duplicate (or empty).
    bool add(Input_t data, std::string_view origin);

    // Uniform pick; nullptr only if the corpus is empty.
    InputPtr pick(Rng_t &rng) const;

    void onExecution(const ExecResult_t &res);

    // Verification: crashes are queued for the verifier instead of saved.
    void enableVerification(std::size_t maxPending = 256);
    // Back to saving crashes directly; what is still queued goes to crashes/unverified/.
    void disableVerification();
    std::optional<Candidate_t> nextCandidate(std::chrono::milliseconds wait);
    void reportCandidate(const Candidate_t &c, unsigned long hits, unsigned long tries);
    std::size_t pendingCount() const;
    // Crashes from this agent the verifier could not reproduce.
    uint32_t unconfirmedFrom(unsigned int agentId) const;

    std::size_t size() const;
    Stats_t stats() const;
    const Oracle_t &oracle() const { return *Oracle_; }

private:
    void saveObjective(const ExecResult_t &res);
    void recordObjective(std::span<const uint8_t> input, NyxReturnValue ret, std::string_view aux,
                         uint64_t h, unsigned int agentId, std::string_view note);

    std::unique_ptr<Oracle_t> Oracle_;
    std::size_t MaxInputSize_;

    mutable std::shared_mutex Mutex_;
    std::vector<InputPtr> Entries_;
    std::unordered_set<uint64_t> Hashes_;

    std::mutex ObjMutex_;
    std::unordered_set<uint64_t> ObjHashes_;

    mutable std::mutex CandMutex_; // guards everything about verification below
    std::condition_variable CandCv_;
    std::deque<Candidate_t> Pending_;
    bool VerifyOn_ = false;
    std::size_t MaxPending_ = 256;

    std::filesystem::path CorpusDir_; // empty = no persistence
    std::filesystem::path CrashDir_;

    std::atomic<uint64_t> Execs_{0};
    std::atomic<uint64_t> Objectives_{0};
    std::atomic<uint64_t> Unconfirmed_{0};
    std::array<std::atomic<uint32_t>, kMaxAgents> UnconfirmedBy_{};
};