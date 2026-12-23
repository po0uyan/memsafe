<div align="center">

# 🔐 memsafe

Keep secrets in memory that is locked, sealed, and wiped when you're done.

[![Crates.io](https://img.shields.io/crates/v/memsafe.svg)](https://crates.io/crates/memsafe)
[![Downloads](https://img.shields.io/crates/d/memsafe.svg)](https://crates.io/crates/memsafe)
[![GitHub](https://img.shields.io/badge/GitHub-po0uyan%2Fmemsafe-181717?logo=github)](https://github.com/po0uyan/memsafe)
[![docs.rs](https://img.shields.io/badge/docs.rs-memsafe-1f425f?logo=docs.rs)](https://docs.rs/memsafe)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

</div>

## 🤝 Trusted by

Real projects use memsafe to hold their secrets:

| Project | Secret it protects |
|---|---|
| [Redox OS `pkgar`](https://github.com/redox-os/pkgar) | Package-signing key passphrase. Redox's [installer](https://github.com/redox-os/installer), [pkgutils](https://github.com/redox-os/pkgutils) and [redoxer](https://github.com/redox-os/redoxer) use it through `pkgar`. |
| [Rowel](https://github.com/fwdai/rowel) | Vault keys in a local-first secrets manager |
| [Miaominal](https://github.com/cppakko/Miaominal) | Credentials in an SSH workspace |
| [spg](https://github.com/po0uyan/rust-secure-pass-gen) | Generated passwords |
| [oxcrypt](https://github.com/agucova/oxcrypt) | Vault keys and passwords in a Cryptomator client |
| [Smile2Unlock](https://github.com/Smile2Unlock/Smile2Unlock_v2) | Secret buffer in a Windows credential provider |
| [pk-manager](https://github.com/mortezashojaei/pk-manager) | Private keys |
| [shimpz-cli](https://github.com/TheShimpz/shimpz-cli) | Secrets stored by the CLI |
| [akasha](https://github.com/delta-me13/akasha) | Unlock passphrase of its secret store |
| [secret-env](https://github.com/mortezashojaei/secret-env) | Environment variables read straight into a `Secret` |

See [all dependents](https://github.com/po0uyan/memsafe/network/dependents) and
[crates.io reverse dependencies](https://crates.io/crates/memsafe/reverse_dependencies).
Using memsafe? [Open a pull request](https://github.com/po0uyan/memsafe/pulls) to add your
project.

## 🕵️ Try to steal it

```text
$ cargo run --example attack_demo

  plain String
    🔓 stray read while idle ........ "correct-horse-battery-staple"
    🔓 bytes after drop ............. "ttery-staple" still there

  memsafe::Secret
    🔒 stray read while sealed ...... SIGSEGV, process killed
    🔒 stray read after drop ........ SIGSEGV, process killed
    🔒 swap ......................... locked in RAM (kernel flag `lo`)
    🔒 core dump .................... excluded (kernel flag `dd`)
    🔒 fork() child ................. gets zeroes (kernel flag `wf`)
```

**On Unix, a sealed secret can't be read, not even by your own process.** Real output from
Linux ([source](examples/attack_demo.rs)); macOS skips the kernel-flag rows. On some FreeBSD
setups the crash is SIGBUS instead of SIGSEGV.

## 🛡️ What it does

`Secret<N>` keeps your secret in its own locked memory pages, away from the heap, from the
moment it's created until the moment it's wiped:

```rust
use memsafe::Secret;

let mut secret = Secret::<64>::new_with(|buf| {
    buf[..10].copy_from_slice(b"my-api-key");
}).unwrap();

let view = secret.read().unwrap();   // page is readable while `view` lives
assert_eq!(&view[..10], b"my-api-key");
// `view` drops: page is sealed again
// `secret` drops: bytes are wiped, page is unlocked and freed
```

Every secret is:

- **locked in RAM** (`mlock`), so it never goes to swap;
- **sealed between uses** (`PROT_NONE` on Unix), so even a stray pointer in your own process
  crashes instead of reading it;
- **left out of core dumps** and **zeroed in forked children** (Linux, FreeBSD);
- **wiped on drop** with volatile writes the compiler can't optimize away.

If memsafe can't apply one of these on your platform, you get an error, never a weaker secret.
See [When a secret can't be created](#when-a-secret-cant-be-created).

You never write `unsafe`. Formatting a `Secret` with `{:?}` doesn't compile, so it can't slip
into a log line.

## ⚠️ What it does not protect against

Read this before relying on it.

- **Anyone with your privileges or more.** A debugger, `ptrace`, or root can read the page.
- **Hibernation.** The suspend image contains all of RAM, locked pages included. Use full-disk
  or encrypted swap.
- **`fork()` on macOS or Linux before 4.14.** The child gets a copy. Create secrets after forking.
- **Side channels** (timing, speculation, power) and copies left in CPU registers.
- **Physical attacks** such as cold boot, DMA, or RowHammer.
- **Reads on Windows.** Windows can only make the page read-only, so stray reads still work
  there; only writes are blocked.

memsafe has not had a third-party security audit. If your threat model includes the list
above, treat it as one layer of defense, not the whole thing. Security reports are welcome.

## 🚀 Usage

```shell
cargo add memsafe
```

`Secret<N>` holds up to `N` bytes; unused bytes stay zero.

**Write the secret in place.** `new_with` hands your closure a buffer that is already inside
the locked page. Read from stdin or a file straight into it, and the secret never exists
anywhere else.

**Or hand over one you already have.** `from_bytes` and `TryFrom<String>` copy the bytes in and
then zero the original:

```rust
let secret = Secret::<64>::from_bytes(b"my-api-key".to_vec()).unwrap();
let secret: Secret<64> = String::from("my-api-key").try_into().unwrap();
```

If that fails (input too long, or the OS lock limit is reached), you get the original back
untouched, with the error, instead of losing it. It's only zeroed once the secret is fully
protected.

```rust
match Secret::<4>::try_from(String::from("way-too-long")) {
    Ok(_) => unreachable!(),
    Err((source, err)) => eprintln!("failed ({err}); got back {} bytes", source.len()),
}
```

Zeroing covers the vector's length, not its spare capacity, and can't reach older copies left
behind when a `Vec` or `String` grew. If that matters, use `new_with`.

`TryFrom<&str>` also works, but it can't zero a borrow; that's up to you.

### Protected memory for other types

`MemSafe<T>` is the building block underneath: a locked, sealed region holding any `T`, with
`read()` and `write()` guards. Use it for data you want protected that isn't a secret.

Don't use `MemSafe<String>` for a password. A `String` keeps its bytes on the heap, so only its
header (24 bytes on 64-bit) would be protected. That's why `Secret<N>` only accepts a fixed-size byte array.

### Compile-time access states

With the `type-state` feature, the access mode is part of the type, so reading a sealed buffer
is a compile error:

```rust
use memsafe::type_state::MemSafe;

let secret = MemSafe::new([0_u8; 32]).unwrap();  // sealed
let mut secret = secret.read_write().unwrap();   // writable
secret[..4].copy_from_slice(b"data");
let secret = secret.read_only().unwrap();        // read-only
```

`Secret<N>` doesn't have a type-state version yet.

## Cost

Creating a secret takes three syscalls, four on FreeBSD, or five on Linux. Every `read()` or
`write()` takes two more, to unseal and reseal. From the
[criterion benches](benches/memsafe_bench.rs) on Apple Silicon (`cargo bench` to run them
yourself):

| Operation | memsafe | `Vec<u8>` |
|---|---|---|
| Create and drop a 64 B secret | ~2.8 µs | ~9.5 ns |
| Create and drop a 4 KiB secret | ~3.8 µs | |
| Read (unseal, read, reseal) | ~1.1 µs | ~0.35 ns |
| Write (unseal, write, reseal) | ~1.1 µs | |

That's nothing for keys and passwords. In a hot loop, open one guard and do all the work inside
it.

Each secret takes at least one whole page (4 KiB on most Linux and Windows machines, 16 KiB on
Apple Silicon) and counts toward the OS limit on locked memory. On Linux that limit is 8 MiB on
recent kernels and 64 KiB on older ones, so check `ulimit -l` if you need many secrets.

## 💻 Platforms

🐧 Linux · 🍎 macOS · 🪟 Windows · 😈 FreeBSD · ⚙️ other Unixes, tested in CI on 11 targets
across x86_64, aarch64, ARM, i686, RISC-V, and PowerPC. FreeBSD 14 and 15 run in real FreeBSD
VMs. The right backend (`libc` or `winapi`) is picked automatically; there are no backend
features to choose.

| Protection | Linux | FreeBSD | macOS | Windows |
|---|---|---|---|---|
| Locked in RAM | ✓ | ✓ | ✓ | ✓ |
| Sealed between uses | ✓ | ✓ | ✓ | writes only |
| Kept out of core dumps | 3.4+ | ✓ | — | — |
| Zeroed in forked children | 4.14+ | ✓ | — | no fork |
| Zeroed before use, wiped on drop | ✓ | ✓ | ✓ | ✓ |

On an older Linux kernel, memsafe skips only the protection the kernel lacks and keeps the rest.

## When a secret can't be created

memsafe fails closed. If it can't apply a protection it promises on your platform, you get an
error, not a secret, and nothing is left behind. If the failure comes before your `new_with`
closure, the closure never runs. If sealing the page fails after it, the page is wiped. Either
way the page is released, and `from_bytes` gives you your source back untouched. There's no
fallback to weaker memory and no setting that turns one on. If your program can do without a
protection, that's its decision to make, by handling the error.

`err.operation()` says which step failed. The usual one is `Operation::Lock`: the OS refused to
lock more memory for this process. Each secret locks at least one page, so with 4 KiB pages a
64 KiB limit fits 16 secrets.

| OS | What limits locking |
|---|---|
| Linux | The per-process limit (`ulimit -l`). Raise it with `LimitMEMLOCK=` in systemd or `--ulimit memlock=` in Docker, or grant `CAP_IPC_LOCK`. |
| FreeBSD | The per-process limit and the system-wide `vm.max_user_wired`. With `security.bsd.unprivileged_mlock=0`, only root may lock. Jails also need `allow.mlock`. |
| Windows | The process's minimum working set. Raise it with `SetProcessWorkingSetSize`. |

## How it works

1. Allocate a private page with `mmap` (`VirtualAlloc` on Windows) and lock it with `mlock`
   (`VirtualLock`). On Linux, also mark it `MADV_DONTDUMP` and `MADV_WIPEONFORK`; on FreeBSD,
   map it with `MAP_NOCORE` and mark it `minherit(INHERIT_ZERO)`.
2. Zero the page. The OS should already hand it over zeroed, but kernels have shipped bugs
   that return a "fresh" page still holding old bytes (FreeBSD EN-26:03 and EN-26:05), so
   memsafe doesn't rely on it. CI proves this by rerunning the whole suite with every fresh
   page filled with junk first (`RUSTFLAGS="--cfg memsafe_dirty_pages" cargo test`).
3. Run your `new_with` closure on a buffer inside that page.
4. Seal the page with `mprotect` (`VirtualProtect`). Each `read()` or `write()` guard unseals it
   and reseals it when dropped.
5. On drop, zero every byte with `write_volatile` and a compiler fence, then unlock and unmap.

If setup fails or your closure panics, the page is wiped and released the same way. CI checks
this for every step by making each one fail on purpose
(`RUSTFLAGS="--cfg memsafe_fault_injection" cargo test`).

## 🆚 Others vs memsafe

Popular Rust crates for secrets fall into two groups: **wipe-on-drop wrappers**, which clear a
value when it's dropped, and **secure allocators**, which hand out locked, guarded memory as raw
pointers.

| | Wipe-on-drop wrappers | Secure allocators | memsafe |
|---|---|---|---|
| Wiped on drop | ✅ | on manual `free()` | ✅ |
| Kept out of swap | | ✅ | ✅ |
| Excluded from core dumps | | Linux, FreeBSD | Linux, FreeBSD |
| Sealed between uses | | manual `mprotect` calls | ✅ automatic |
| Guard pages and canary | | ✅ | planned |
| Safe API, no `unsafe` | ✅ | | ✅ |
| Cost per access | none | syscalls if you seal | two syscalls |

**Wrappers** are cheap, but while the secret is alive it sits in ordinary memory, where it can
be swapped to disk, end up in a crash dump, or be read through a stray pointer. **Secure
allocators** protect the memory well, but you get a raw pointer, write `unsafe` code, and seal
and free the memory yourself. **memsafe** does the locking, sealing, and wiping for you, behind
a safe type. Guard pages (no-access pages around the secret, so writing past its end crashes
right away) are next on the roadmap.

## Roadmap

- Fork protection on OpenBSD and NetBSD (`minherit(INHERIT_ZERO)`)
- A closure-based access API, so the page is always resealed when the closure returns
- Guard pages around each secret, so overruns crash immediately (FreeBSD can build them with
  `MAP_GUARD`)
- Excluding secrets from Windows crash dumps
- Encrypting the page while it's sealed

See the [milestones](https://github.com/po0uyan/memsafe/milestones) for progress.

## Contributing

Issues and pull requests are welcome.

```shell
cargo test
cargo test --features type-state
cargo clippy --all-targets
```

## License

MIT. See [LICENSE](LICENSE).
