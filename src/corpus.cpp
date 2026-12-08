#include "corpus.hpp"

#include <fmt/format.h>
#include <system_error>

namespace
{
    void writeCase(const std::filesystem::path &file, std::span<const uint8_t> input, std::string_view aux)
    {
        writeFile(file, input);
        if (!aux.empty())
            writeFile(file.string() + ".aux", aux);
    }
} // namespace

Corpus_t::Corpus_t(std::unique_ptr<Oracle_t> oracle, std::size_t maxInputSize)
    : Oracle_(std::move(oracle)), MaxInputSize_(maxInputSize) {}

void Corpus_t::enablePersistence(const std::filesystem::path &root)
{
    std::error_code ec;
    const auto corpusDir = root / "corpus";
    const auto crashDir = root / "crashes";
    for (const auto &dir : {corpusDir, crashDir, crashDir / "unconfirmed", crashDir / "unverified"})
    {
        std::filesystem::create_directories(dir, ec);
        if (ec)
        {
            DebugPrint<0>("corpus", "Cannot create {}: {}\n", dir.string(), ec.message());
            return;
        }
    }
    CorpusDir_ = corpusDir;
    CrashDir_ = crashDir;
}

std::size_t Corpus_t::loadSeeds(const std::filesystem::path &dir)
{
    std::error_code ec;
    std::size_t loaded = 0;
    for (const auto &entry : std::filesystem::directory_iterator(dir, ec))
    {
        if (!entry.is_regular_file(ec))
            continue;
        if (auto data = readFile(entry.path()); data && add(std::move(*data), "seed"))
            ++loaded;
    }
    if (ec)
        DebugPrint<0>("corpus", "Cannot read seeds from {}: {}\n", dir.string(), ec.message());
    return loaded;
}

bool Corpus_t::add(Input_t data, std::string_view origin)
{
    if (data.size() > MaxInputSize_)
        data.resize(MaxInputSize_);
    if (data.empty())
        return false;

    const uint64_t h = fnv1a64(data);
    auto entry = std::make_shared<const Input_t>(std::move(data)); // allocate outside the lock

    std::size_t id;
    {
        std::unique_lock lock(Mutex_);
        if (!Hashes_.insert(h).second)
            return false;
        id = Entries_.size();
        Entries_.push_back(entry);
    }

    DebugPrint<1>("corpus", "New entry #{} ({} bytes, from {})\n", id, entry->size(), origin);
    if (!CorpusDir_.empty())
        writeFile(CorpusDir_ / fmt::format("id_{:06}_{}_{:016x}", id, origin, h), *entry);
    return true;
}

InputPtr Corpus_t::pick(Rng_t &rng) const
{
    std::shared_lock lock(Mutex_);
    if (Entries_.empty())
        return nullptr;
    return Entries_[randBelow(rng, Entries_.size())];
}

void Corpus_t::onExecution(const ExecResult_t &res)
{
    Execs_.fetch_add(1, std::memory_order_relaxed);

    switch (Oracle_->evaluate(res))
    {
    case Verdict::Boring:
        return;
    case Verdict::Interesting:
        add(Input_t(res.input.begin(), res.input.end()), fmt::format("agent{}", res.agentId));
        return;
    case Verdict::Objective:
        saveObjective(res);
        return;
    }
}

void Corpus_t::saveObjective(const ExecResult_t &res)
{
    const uint64_t h = fnv1a64(res.input);
    {
        std::lock_guard lock(ObjMutex_);
        if (!ObjHashes_.insert(h).second)
            return;
    }

    {
        std::lock_guard lock(CandMutex_);
        if (VerifyOn_)
        {
            if (Pending_.size() < MaxPending_)
            {
                Pending_.push_back({Input_t(res.input.begin(), res.input.end()), res.ret,
                                    std::string(res.aux), res.agentId, h});
                CandCv_.notify_one();
                DebugPrint<0>("corpus", "[?] {} from agent {} ({} bytes), queued for verification\n",
                              ret_name(res.ret), res.agentId, res.input.size());
                return;
            }
            DebugPrint<0>("corpus", "[!] verification queue full, {} from agent {} saved as unverified\n",
                          ret_name(res.ret), res.agentId);
            if (!CrashDir_.empty())
                writeCase(CrashDir_ / "unverified" / fmt::format("{}_{:016x}_agent{}", ret_name(res.ret), h, res.agentId),
                          res.input, res.aux);
            return;
        }
    }

    recordObjective(res.input, res.ret, res.aux, h, res.agentId, "");
}

void Corpus_t::recordObjective(std::span<const uint8_t> input, NyxReturnValue ret, std::string_view aux,
                               uint64_t h, unsigned int agentId, std::string_view note)
{
    const uint64_t n = Objectives_.fetch_add(1, std::memory_order_relaxed);
    DebugPrint<0>("corpus", "[!] {} found by agent {} ({} bytes){}{}\n",
                  ret_name(ret), agentId, input.size(), note.empty() ? "" : ", ", note);
    if (!CrashDir_.empty())
        writeCase(CrashDir_ / fmt::format("{}_{:04}_{:016x}", ret_name(ret), n, h), input, aux);
}

void Corpus_t::enableVerification(std::size_t maxPending)
{
    std::lock_guard lock(CandMutex_);
    VerifyOn_ = true;
    MaxPending_ = maxPending;
}

void Corpus_t::disableVerification()
{
    std::deque<Candidate_t> left;
    {
        std::lock_guard lock(CandMutex_);
        if (!VerifyOn_)
            return;
        VerifyOn_ = false;
        left.swap(Pending_);
    }
    if (!left.empty())
        DebugPrint<0>("corpus", "[!] {} crash(es) not verified, saved to crashes/unverified/\n", left.size());
    if (CrashDir_.empty())
        return;
    for (const auto &c : left)
        writeCase(CrashDir_ / "unverified" / fmt::format("{}_{:016x}_agent{}", ret_name(c.ret), c.hash, c.agentId),
                  c.input, c.aux);
}

std::optional<Corpus_t::Candidate_t> Corpus_t::nextCandidate(std::chrono::milliseconds wait)
{
    std::unique_lock lock(CandMutex_);
    if (!CandCv_.wait_for(lock, wait, [&] { return !Pending_.empty(); }))
        return std::nullopt;
    Candidate_t c = std::move(Pending_.front());
    Pending_.pop_front();
    return c;
}

void Corpus_t::reportCandidate(const Candidate_t &c, unsigned long hits, unsigned long tries)
{
    if (hits != 0)
    {
        recordObjective(c.input, c.ret, c.aux, c.hash, c.agentId,
                        fmt::format("confirmed by the verifier {}/{}", hits, tries));
        return;
    }

    Unconfirmed_.fetch_add(1, std::memory_order_relaxed);
    if (c.agentId < kMaxAgents)
        UnconfirmedBy_[c.agentId].fetch_add(1, std::memory_order_relaxed);
    DebugPrint<0>("corpus", "[-] {} from agent {} NOT reproduced by the verifier (0/{}): agent {} may be in a bad state\n",
                  ret_name(c.ret), c.agentId, tries, c.agentId);
    if (!CrashDir_.empty())
        writeCase(CrashDir_ / "unconfirmed" / fmt::format("{}_{:016x}_agent{}", ret_name(c.ret), c.hash, c.agentId),
                  c.input, c.aux);
}

std::size_t Corpus_t::pendingCount() const
{
    std::lock_guard lock(CandMutex_);
    return Pending_.size();
}

uint32_t Corpus_t::unconfirmedFrom(unsigned int agentId) const
{
    return agentId < kMaxAgents ? UnconfirmedBy_[agentId].load(std::memory_order_relaxed) : 0;
}

std::size_t Corpus_t::size() const
{
    std::shared_lock lock(Mutex_);
    return Entries_.size();
}

Corpus_t::Stats_t Corpus_t::stats() const
{
    return {Execs_.load(std::memory_order_relaxed), size(), Objectives_.load(std::memory_order_relaxed),
            Unconfirmed_.load(std::memory_order_relaxed), pendingCount()};
}