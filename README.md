# Sunfyre

A lightweight, PEB-aware loader for executing Havoc beacons via manual API resolution and remote process injection — built for red team tradecraft and EDR evasion research.

## ✨ Features

- 🧭 **PEB Walk** — Enumerates loaded modules directly from the Process Environment Block, skipping standard module-listing APIs.
- 🔍 **Manual API Resolution** — Walks export tables to resolve required function addresses at runtime, without static imports.
- ⚙️ **Dynamic Function Calling** — Invokes resolved functions through dynamically constructed call paths.
- 🔐 **AES Runtime Decryption** — Beacon payload is stored encrypted and decrypted only in memory at execution time.
- 🛡️ **NTAPI Execution** — Runs through native NT APIs instead of higher-level Win32 calls.
- 💉 **Remote Process Injection** — Injects and executes the decrypted Havoc beacon into a remote process by PID.

## 🧠 How It Works

1. Walk the PEB to locate loaded modules (`ntdll.dll`, `kernel32.dll`, etc.) without relying on `GetModuleHandle`.
2. Parse export tables manually to resolve the NTAPI functions needed for injection and execution.
3. Decrypt the embedded Havoc beacon payload with AES at runtime — it never touches disk in plaintext.
4. Open a handle to the target PID and inject the decrypted beacon using the resolved NTAPI calls.
5. Execute the beacon in the remote process.

## 🚀 Usage

```bash
sunfyre.exe <target_pid>
```

> Replace `<target_pid>` with the PID of the process you want to inject into.

## 🛠️ Build

```bash
# add your build steps here, e.g.:
git clone https://github.com/dilipk5/sunfyre.git
cd sunfyre
# build command (make / msbuild / cl.exe, etc.)
```

## ⚠️ Disclaimer

Sunfyre is intended **strictly for authorized red team engagements, CTFs, and malware development research** in environments you own or have explicit permission to test. The author assumes no liability for misuse. Always operate within the scope of a signed engagement and applicable law.

## 📄 License

Specify your license here (e.g., MIT).

## Demo

<img width="2446" height="1209" alt="image" src="https://github.com/user-attachments/assets/8252cffe-1c88-43bf-b881-55c2af68e427" />
