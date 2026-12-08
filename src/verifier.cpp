#include "verifier.hpp"

#include <algorithm>
#include <chrono>

Verifier_t::Verifier_t(CorpusPtr corpus, const FuzzerConfig_t &config, unsigned int firstId)
    : Config_(config), Corpus_(std::move(corpus)), NextId_(firstId)
{
    if (!startVm())
        return;
    if (!qualifyCanary(kQualifyRuns))
    {
        CanaryRejected_ = true;
        Exec_.reset();
    }
}

bool Verifier_t::startVm()
{
    Exec_.reset(); // shut the old VM down first

    // libnyx creates each worker's files with create_new, so a restarted VM
    // needs an id that was never used in this workdir.
    const unsigned int id = NextId_++;
    nyx_config_set_process_role(Config_.nyxConf, Child);
    Exec_.emplace(Config_, id);
    if (!Exec_->ok())
    {
        DebugPrint<0>("verifier", "[-] nyx_new failed for the verifier (worker {})\n", id);
        Exec_.reset();
        return false;
    }
    DebugPrint<0>("verifier", "Verifier VM ready (worker {})\n", id);
    return true;
}

bool Verifier_t::canaryOk()
{
    return Exec_->exec(Config_.canary).ret == Normal;
}

bool Verifier_t::qualifyCanary(unsigned runs)
{
    using clock = std::chrono::steady_clock;
    clock::duration total{};
    for (unsigned k = 0; k < runs; ++k)
    {
        const auto t0 = clock::now();
        const ExecOutcome_t out = Exec_->exec(Config_.canary);
        total += clock::now() - t0;
        if (out.ret != Normal)
        {
            DebugPrint<0>("verifier", "[-] canary run {}/{} on a fresh VM ended in {}{}{}\n", k + 1, runs,
                          ret_name(out.ret), out.aux.empty() ? "" : " | ", out.aux);
            return false;
        }
    }
    const double ms = std::chrono::duration<double, std::milli>(total).count() / runs;
    DebugPrint<0>("verifier", "Canary qualified: {} bytes, {:.1f} ms per run ({} runs)\n",
                  Config_.canary.size(), ms, runs);
    return true;
}

void Verifier_t::run()
{
    using namespace std::chrono_literals;
    const unsigned long tries = std::max(Config_.verifyTries, 1UL);

    while (Exec_ && !g_stop.load(std::memory_order_relaxed))
    {
        auto c = Corpus_->nextCandidate(200ms);
        if (!c)
        {
            if (Stop_.load(std::memory_order_acquire))
                break;
            continue;
        }

        unsigned long hits = 0, ran = 0;
        bool vmDead = false;
        for (unsigned long t = 0; t < tries && !g_stop.load(std::memory_order_relaxed); ++t)
        {
            const ExecOutcome_t out = Exec_->exec(c->input);
            ++ran;
            if (isFatal(out.ret))
            {
                vmDead = true;
                break;
            }
            hits += out.ret == c->ret;
        }

        // The VM was clean before this candidate (canary passed after the
        // previous one), so the verdict stands. Check it is still clean
        // before trusting the next one.
        const bool healthy = !vmDead && canaryOk();
        Corpus_->reportCandidate(*c, hits, ran);

        if (!healthy)
        {
            DebugPrint<0>("verifier",
                          "[!] after the {} from agent {} the verifier VM {}: this input leaves VMs in a bad state, restarting the verifier\n",
                          ret_name(c->ret), c->agentId, vmDead ? "died" : "fails the canary");
            if (Restarts_++ >= kMaxRestarts || !startVm() || !canaryOk())
            {
                DebugPrint<0>("verifier", "[-] giving up on verification\n");
                Exec_.reset();
                break;
            }
        }
    }

    Corpus_->disableVerification();
}