#include "master.hpp"

#include <algorithm>
#include <bit>
#include <fstream>
#include <future>
#include <thread>

Master_t::Master_t(const FuzzerConfig_t &conf)
    : Config_(conf),
      // The oracle is chosen here; swap in any Oracle_t subclass.
      Corpus_(std::make_shared<Corpus_t>(std::make_unique<CoverageOracle_t>(), maxInputSize(conf))),
      Agents_()
{
    configureNyx(Config_);
}

void Master_t::run()
{
    DebugPrint<0>("master", "Starting QEMU-Nyx (waiting for the root snapshot)...\n");

    const bool wantVerifier = Config_.verifyTries != 0;
    std::promise<void> startPromise;
    const std::shared_future<void> start = startPromise.get_future().share();
    std::vector<std::thread> threads;
    threads.reserve(Config_.nAgents);
    Agents_.resize(Config_.nAgents);

    std::size_t readyCount = 0;
    bool parentOk = false;
    for (unsigned long i = 0; i < Config_.nAgents; i++)
    {
        // The verifier is a child VM, so even a single agent must be a parent then.
        const auto role = (Config_.nAgents <= 1 && !wantVerifier) ? StandAlone : (i == 0 ? Parent : Child);
        nyx_config_set_process_role(Config_.nyxConf, role);

        std::promise<bool> created;
        std::future<bool> createdFut = created.get_future();

        threads.emplace_back([this, i, start, created = std::move(created)]() mutable
                             {
            bool ok = false;
            try {
                Agents_[i] = std::make_unique<Agent_t>(Corpus_, Config_, static_cast<unsigned int>(i));
                ok = Agents_[i]->getStatus() == AgentStatus::Ready;
            } catch (const std::exception& e) {
                DebugPrint<0>("master", "Agent {} threw: {}\n", i, e.what());
            }
            created.set_value(ok);
            if (!ok) return;

            start.wait();
            Agents_[i]->run(); });

        if (!createdFut.get())
        {
            DebugPrint<0>("master", "Failed to start agent {}\n", i);
            if (i == 0 && Config_.nAgents > 1)
            {
                DebugPrint<0>("master", "Parent agent failed, children can't start\n");
                break;
            }
            continue;
        }

        if (i == 0)
            parentOk = true;
        DebugPrint<1>("master", "Agent {} ready to run\n", i);
        ++readyCount;
    }

    if (readyCount == 0)
    {
        DebugPrint<0>("master", "No agent to run. Returning...\n");
        startPromise.set_value();
        for (auto &t : threads)
            t.join();
        return;
    }

    std::thread verifierThread;
    auto shutdown = [&]
    {
        for (auto &t : threads)
            t.join();
        if (Verifier_)
            Verifier_->requestStop(); // finish the queue, then hand back the rest
        if (verifierThread.joinable())
            verifierThread.join();
    };
    auto abortRun = [&]
    {
        g_stop.store(true); // the threads must still be joined
        startPromise.set_value();
        shutdown();
    };

    // The verifier: one more VM on the same root snapshot, after every agent's worker id.
    if (wantVerifier && parentOk)
    {
        std::promise<bool> created;
        std::future<bool> createdFut = created.get_future();
        verifierThread = std::thread([this, start, created = std::move(created)]() mutable
                                     {
            bool ok = false;
            try {
                Verifier_ = std::make_unique<Verifier_t>(Corpus_, Config_, static_cast<unsigned int>(Config_.nAgents));
                ok = Verifier_->ok();
            } catch (const std::exception& e) {
                DebugPrint<0>("master", "Verifier threw: {}\n", e.what());
            }
            created.set_value(ok);
            if (!ok) return;

            start.wait();
            Verifier_->run(); });

        if (createdFut.get())
        {
            Corpus_->enableVerification();
        }
        else if (Verifier_ && Verifier_->canaryRejected())
        {
            DebugPrint<0>("master", "[-] the canary does not always exit normally on a fresh VM: "
                                    "either it is not benign or the root snapshot is broken. Stopping.\n");
            abortRun();
            return;
        }
        else
        {
            DebugPrint<0>("master", "[-] verifier did not start: crashes are saved without confirmation\n");
        }
    }
    else
    {
        DebugPrint<0>("master", "[!] no verifier: the canary ({} bytes) is used without being qualified\n",
                      Config_.canary.size());
    }

    Corpus_->enablePersistence(Config_.workdir);
    if (Config_.covInterval != 0 && !initCoverageDir())
        DebugPrint<0>("master", "[-] coverage will not be dumped\n");

    if (!Config_.seedsDir.empty())
    {
        const auto n = Corpus_->loadSeeds(Config_.seedsDir);
        DebugPrint<0>("master", "Loaded {} seed(s) from {}\n", n, Config_.seedsDir);
    }
    if (Corpus_->size() == 0)
    {
        std::unique_ptr<Mutator_t> tempMut = MutatorRegistry_t::instance().create(Config_.mutator);
        if (!tempMut)
        {
            DebugPrint<0>("master", "[-] unknown mutator '{}'\n", Config_.mutator);
            g_stop.store(true); // the threads must still be joined
            startPromise.set_value();
            shutdown();
            return;
        }
        Corpus_->add(tempMut->emptyInput(), "default");
    }

    DebugPrint<0>("master", "Fuzzing with {} agent(s), mutator '{}', oracle '{}', {}\n",
                  readyCount, Config_.mutator, Corpus_->oracle().name(),
                  Verifier_ && Verifier_->ok() ? fmt::format("crashes verified {}x", Config_.verifyTries)
                                               : std::string("crashes not verified"));

    const auto startTime = std::chrono::steady_clock::now();
    startPromise.set_value();

    using namespace std::chrono_literals;
    auto lastPrint = startTime;
    auto lastCov = startTime;
    const auto covEvery = std::chrono::seconds(Config_.covInterval);
    auto anyAlive = [this]
    {
        return std::any_of(Agents_.begin(), Agents_.end(), [](const auto &a)
                           {
            if (!a) return false;
            const auto s = a->getStatus();
            return s == AgentStatus::Ready || s == AgentStatus::Running; });
    };
    while (anyAlive())
    {
        std::this_thread::sleep_for(100ms);
        if (const auto now = std::chrono::steady_clock::now(); now - lastPrint >= 5s)
        {
            lastPrint = now;
            printStats(startTime);
        }
        if (const auto now = std::chrono::steady_clock::now(); !CovDir_.empty() && now - lastCov >= covEvery)
        {
            lastCov = now;
            dumpCoverage(startTime);
        }
    }

    shutdown();
    printStats(startTime);
    if (!CovDir_.empty())
        dumpCoverage(startTime);
}

bool Master_t::initCoverageDir()
{
    const auto dir = std::filesystem::path(Config_.workdir) / "coverage";
    std::error_code ec;
    std::filesystem::create_directories(dir / "history", ec);
    if (ec)
    {
        DebugPrint<0>("master", "[-] cannot create {}: {}\n", (dir / "history").string(), ec.message());
        return false;
    }
    if (!Corpus_->oracle().coverage())
    {
        DebugPrint<0>("master", "[!] oracle '{}' does not track coverage\n", Corpus_->oracle().name());
        return false;
    }

    std::ofstream csv(dir / "plot.csv", std::ios::trunc);
    if (!csv)
    {
        DebugPrint<0>("master", "[-] cannot write {}\n", (dir / "plot.csv").string());
        return false;
    }
    // edges: map entries hit at least once; buckets: (entry, hit-count bucket)
    // pairs, the finer measure the oracle uses to call an input interesting.
    csv << "elapsed_s,execs,corpus,edges,buckets,crash_edges,objectives,unconfirmed\n";
    CovDir_ = dir;
    LastCovBits_ = 0;
    DebugPrint<0>("master", "Dumping coverage to {} every {}s\n", dir.string(), Config_.covInterval);
    return true;
}

void Master_t::dumpCoverage(std::chrono::steady_clock::time_point start)
{
    const auto cov = Corpus_->oracle().coverage();
    if (!cov)
        return;
    // Read after the maps: a corpus entry is only added once its coverage is in the map,
    // so the counts are never ahead of the coverage they go with.
    const auto s = Corpus_->stats();
    const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start).count();

    auto count = [](const Input_t &map)
    {
        std::size_t edges = 0, bits = 0;
        for (const uint8_t b : map)
        {
            edges += b != 0;
            bits += static_cast<std::size_t>(std::popcount(b));
        }
        return std::pair{edges, bits};
    };
    const auto [edges, bits] = count(cov->normal);
    const auto [crashEdges, crashBits] = count(cov->crash);

    if (!cov->normal.empty() && !writeFileAtomic(CovDir_ / "bitmap", cov->normal))
        DebugPrint<0>("master", "[-] cannot write {}\n", (CovDir_ / "bitmap").string());
    if (!cov->crash.empty() && !writeFileAtomic(CovDir_ / "crash_bitmap", cov->crash))
        DebugPrint<0>("master", "[-] cannot write {}\n", (CovDir_ / "crash_bitmap").string());

    // Coverage only grows, so a history snapshot is needed only when it did.
    if (bits != LastCovBits_)
    {
        LastCovBits_ = bits;
        writeFileAtomic(CovDir_ / "history" / fmt::format("bitmap_{:08}", elapsed), cov->normal);
    }

    std::ofstream csv(CovDir_ / "plot.csv", std::ios::app);
    csv << fmt::format("{},{},{},{},{},{},{},{}\n", elapsed, s.execs, s.entries, edges, bits,
                       crashEdges, s.objectives, s.unconfirmed);

    DebugPrint<1>("master", "coverage: {} edges, {} buckets ({} crash edges)\n", edges, bits, crashEdges);
}

void Master_t::printStats(std::chrono::steady_clock::time_point start) const
{
    const auto s = Corpus_->stats();
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    DebugPrint<0>("master", "execs: {} ({:.1f}/s) | corpus: {} | objectives: {} | unconfirmed: {} | pending: {}\n",
                  s.execs, secs > 0 ? s.execs / secs : 0.0, s.entries, s.objectives, s.unconfirmed, s.pending);
}