#include "executor.hpp"

#include <algorithm>
#include <vector>

#include <cpuid.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

namespace
{
    // CPUs this process may run on, performance cores first (CPUID 0x1A core
    // type 0x40 = P-core, 0x20 = E-core; non-hybrid CPUs report 0).
    const std::vector<int> &pinOrder()
    {
        static const std::vector<int> order = []
        {
            const pthread_t self = pthread_self();
            cpu_set_t saved;
            CPU_ZERO(&saved);
            if (pthread_getaffinity_np(self, sizeof(saved), &saved) != 0)
                return std::vector<int>{};

            const bool hasLeaf1A = __get_cpuid_max(0, nullptr) >= 0x1a;
            std::vector<int> big, little;
            for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
            {
                if (!CPU_ISSET(cpu, &saved))
                    continue;
                unsigned int type = 0;
                cpu_set_t one;
                CPU_ZERO(&one);
                CPU_SET(cpu, &one);
                if (hasLeaf1A && pthread_setaffinity_np(self, sizeof(one), &one) == 0)
                {
                    unsigned int a, b, c, d;
                    __cpuid_count(0x1a, 0, a, b, c, d);
                    type = a >> 24;
                }
                (type == 0x20 ? little : big).push_back(cpu);
            }
            pthread_setaffinity_np(self, sizeof(saved), &saved);
            big.insert(big.end(), little.begin(), little.end());
            return big;
        }();
        return order;
    }

    // Start the VM with every QEMU thread pinned to one CPU for its whole life.
    //
    // On hybrid CPUs (P + E cores), a QEMU-Nyx process that migrates between
    // core types ends up with guest RAM / snapshot pages modified behind KVM's
    // dirty tracking (KVM-Nyx / Intel PT state does not survive the switch), so
    // those pages are never restored: state leaks from one execution into the
    // next. Campaigns pinned to one core type show no missed page under
    // NYX_VERIFY_RESTORE=1; unpinned ones miss pages within minutes.
    //
    // The child QEMU inherits the affinity of the thread that forks it, so the
    // calling thread is pinned just for nyx_new() and restored afterwards.
    NyxProcess *spawnVm(const FuzzerConfig_t &config, unsigned int id)
    {
        const std::vector<int> &cpus = pinOrder();
        if (!config.cpuPin || cpus.empty())
            return nyx_new(config.nyxConf, id);

        const int cpu = cpus[id % cpus.size()];
        const pthread_t self = pthread_self();
        cpu_set_t saved, one;
        CPU_ZERO(&saved);
        CPU_ZERO(&one);
        CPU_SET(cpu, &one);
        const bool pinned = pthread_getaffinity_np(self, sizeof(saved), &saved) == 0 &&
                            pthread_setaffinity_np(self, sizeof(one), &one) == 0;
        if (!pinned)
            DebugPrint<0>("executor", "[!] cannot pin worker {} to CPU {}: it may leak memory across resets\n", id, cpu);

        NyxProcess *proc = nyx_new(config.nyxConf, id);

        if (pinned)
        {
            pthread_setaffinity_np(self, sizeof(saved), &saved);
            DebugPrint<0>("executor", "worker {} pinned to CPU {}\n", id, cpu);
        }
        return proc;
    }
}

void configureNyx(const FuzzerConfig_t &config)
{
    nyx_config_set_workdir_path(config.nyxConf, config.workdir.c_str());
    nyx_config_set_input_buffer_size(config.nyxConf, config.kAgentPayloadBytes);
    nyx_config_set_input_buffer_write_protection(config.nyxConf, true);
    if (config.verbose)
        nyx_config_set_hprintf_fd(config.nyxConf, STDERR_FILENO);
}

Executor_t::Executor_t(const FuzzerConfig_t &config, unsigned int id)
    : Proc_(spawnVm(config, id), &nyx_shutdown)
{
    if (!Proc_)
        return;

    Bitmap_ = std::span<const uint8_t>(nyx_get_bitmap_buffer(Proc_.get()),
                                       nyx_get_bitmap_buffer_size(Proc_.get()));

    const auto sec = std::min(config.timeout_ms / 1000, 255UL);
    const auto usec = (config.timeout_ms % 1000) * 1000;
    nyx_option_set_reload_mode(Proc_.get(), true);
    nyx_option_set_timeout(Proc_.get(), static_cast<uint8_t>(sec), static_cast<uint32_t>(usec));
    nyx_option_apply(Proc_.get());
}

ExecOutcome_t Executor_t::exec(std::span<const uint8_t> input)
{
    // libnyx takes a non-const pointer but only copies from it.
    nyx_set_afl_input(Proc_.get(), const_cast<uint8_t *>(input.data()), static_cast<uint32_t>(input.size()));
    const NyxReturnValue r = nyx_exec(Proc_.get());

    uint32_t n = nyx_get_aux_string(Proc_.get(), reinterpret_cast<uint8_t *>(Aux_.data()),
                                    static_cast<uint32_t>(Aux_.size() - 1));
    n = std::min<uint32_t>(n, Aux_.size() - 1);
    return {r, std::string_view(Aux_.data(), n)};
}
