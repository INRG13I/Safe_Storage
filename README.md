# SafeStorage

SafeStorage is a Windows console application written in C. It simulates a platform for students to register, log in, and upload/retrieve assignments. Under the hood, it's an exercise in hardcore defensive programming. 

The goal here wasn't just to write a file I/O app, but to build something that actively defends against common memory, filesystem, and cryptographic exploits using native Windows APIs.

## The Tech Stack & Security Implementations

### 1. OS-Level Access Control (ACLs)
Windows natively inherits permissions from parent directories, which is terrible for a secure database. Instead of relying on the environment, the app programmatically enforces its own Discretionary Access Control Lists (DACLs) using SDDL (`D:(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)(A;OICI;GA;;;CO)`). This guarantees that only `SYSTEM`, built-in Administrators, and the Creator Owner can even read the generated user directories or password database.

### 2. Beating Symlink Races (TOCTOU)
Since the app requires Administrator privileges to set ACLs, it's a prime target for symbolic link attacks (redirecting a file write to overwrite `C:\Windows\System32`, for example). 
To fix this, I completely avoided string-based path validation. The code uses an "open-then-resolve" strategy: it opens a file handle first, then calls `GetFinalPathNameByHandleA` to verify the absolute path hasn't been maliciously redirected outside the `%AppDir%\users` sandbox.

### 3. Cryptography & Authentication
Passwords are not stored in plaintext. I bypassed older, deprecated crypto libraries in favor of the modern Windows Cryptography Next Generation (CNG) API. 
* **Hashing:** Generates a 16-byte secure salt via `BCryptGenRandom` and hashes the password using SHA-256 (`BCryptHashData`).
* **Timing Attacks:** When verifying logins, the app uses a custom constant-time memory comparison function to prevent attackers from guessing hashes based on CPU execution time.
* **Brute Force:** A rolling lockout mechanism tracks failed logins via `GetTickCount64()`. Five bad attempts within a second temporarily locks out the auth subsystem.

### 4. Asynchronous Thread Pool I/O
To handle large file uploads (tested up to 8GB) without locking the main thread, the app spins up a custom Windows Thread Pool with 4 worker threads. It reads and writes data asynchronously using Overlapped I/O in fixed 64KB chunks. Cross-process mutexes (`CreateMutexA`) ensure the user database doesn't get corrupted during concurrent access.

### 5. Memory Safety
* **Input Bounds:** Rewrote the CLI parser to strictly use bounded reads (`scanf_s`) and safe string comparisons (`_strnicmp`), completely eliminating stack buffer overflow vulnerabilities.
* **Secure Wiping:** Any heap or stack memory that touches a plaintext password is zeroed out using `RtlSecureZeroMemory` before being freed or before the application exits.

## Known Edge Case: Pre-initialization
If a low-privileged user manually creates the `\users` directory or `users.txt` file *before* SafeStorage is run for the very first time, they could theoretically pre-seed it with weak permissions. While the app attempts to overwrite these with secure ACLs on boot, system administrators should ensure the root deployment folder is secure before the first execution.

## Project Structure

```text
.
├── SafeStorage
│   ├── main.c
│   ├── old_main.c
│   ├── SafeStorage.vcxproj
│   └── SafeStorage.vcxproj.user
├── SafeStorageLib
│   ├── Commands.c
│   ├── Commands.h
│   ├── helper.c
│   ├── helper.h
│   ├── includes.h
│   ├── SafeStorageLib.vcxproj
│   └── SafeStorageLib.vcxproj.user
├── SafeStorage.sln
├── SafeStorageUnitTests
│   ├── SafeStorageUnitTests.cpp
│   ├── SafeStorageUnitTests.vcxproj
│   ├── SafeStorageUnitTests.vcxproj.user
│   └── test_includes.hpp
└── vulnerabilities.txt
```

## Build & Run Instructions

1. **Environment:** Windows 10/11 and Visual Studio 2022.
2. **Compilation:** Open `SafeStorage.sln`. Make sure to compile with **Warning Level 4 (`/W4`)** and **Treat Warnings as Errors (`/WX`)** enabled.
3. **Execution:** Because the app provisions OS-level ACLs, the resulting executable **must be run as Administrator**.

## Usage

Launch the executable and use the interactive CLI:

```text
register <username> <password>
login <username> <password>
store <source_file_path> <submission_name>
retrieve <submission_name> <destination_file_path>
logout
exit
