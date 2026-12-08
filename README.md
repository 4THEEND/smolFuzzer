# Scripts for setting the environnement and running the fuzzing campaign

## Install

### Install kAFL

TODO

### Setup the GRUB
```bash
sudo grub-reboot "Advanced options for Ubuntu>Ubuntu, with Linux 6.8.0-nyx+"
sudo reboot
```
### For hybrid CPU
```bash
sudo modprobe -r kvm_intel kvm
sudo taskset -c 0 modprobe kvm_intel
sudo dmesg | grep KVM-NYX | tail -2 
```
### Checks of the setup
```bash
cat /sys/module/kvm_intel/initstate          # live
ls -l /dev/kvm                               # present, group kvm
sudo dmesg | grep -iE "rapl|Oops|BUG" | head # no Oops at boot (otherwise apply the RAPL fix)

cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
```

### Installing QEMU-Nyx
```bash
mkdir vms
cd vms/

git clone git@github.com:4THEEND/QEMU-Nyx.git
git clone git@github.com:nyx-fuzz/packer.git

cd QEMU-Nyx
git switch fix_memory
export LIBRARY_PATH="$PWD/capstone_v4:$LIBRARY_PATH"
./compile_qemu_nyx.sh static
cd ../

cd packer/packer
# run the following command once to create a nyx.ini config file
```

Put in start of `nyx_packer.py`

```python
import multiprocessing as mp
mp.set_start_method("fork")
```

```bash
python3 nyx_packer.py > /dev/null 
cd ../
```

### Installing ParasiteFuzz

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

git clone git@github.com:4THEEND/smolFuzzer.git
git switch ft/syscallGenerator 

cd smolFuzzer
git clone git@github.com:4THEEND/libnyx.git
cd libnyx/libnyx

cargo build --release
cd -
```


# Informations

## Harness infos

The structure of an input given to the harness is 

```c
struct Input {
    int32_t size,
    uint8_t workerId,
    uint8_t buffer[]
}
```

However the mutator only sees the ```buffer``` part and the workerId is added under the hood.

## Mutator 

You can add a custom mutator by extending the ```Mutator_t``` class.
Exemples are available in `mutator.cpp` but the idea is as following

```c
class MyMutator_t : public Mutator_t { ... };
REGISTER_MUTATOR(MyMutator_t, "mine", "my custom strategy");
```

## Creating snapshot

Look [here](https://github.com/nyx-fuzz/Nyx/blob/main/docs/01-Nyx-VMs.md) to see how to create snapshots.