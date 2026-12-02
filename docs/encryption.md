# Encrypted WireSift projects

## Desktop prototype

With an approved SQLCipher 4.20.0 Community and OpenSSL 3.5 LTS runtime installed, select **Project → New Encrypted Project** and choose a passphrase. Open the `.wiresiftx` project using **Open Project** and enter its passphrase. A wrong passphrase is rejected and the encrypted runtime never falls back to plaintext. The plaintext `.wiresift` format remains available for earlier projects and builds without the approved dependency.

The Linux Tk test created an encrypted project, captured a synthetic POST 201, observed encrypted database and WAL files while capture was active, and reopened the same exchange in a separate process after rejecting a wrong passphrase. Ordinary SQLite rejected the encrypted schema. Run `python3 -m tests.gui_encryption_smoke` with the approved runtime and a desktop session. [Automated check](../tests/gui_encryption_smoke.py), [storage tests](../tests/test_project_encryption.py)

Choose **Project → Create encrypted copy…** from an open plaintext or encrypted project. Select a new `.wiresiftx` filename and enter the copy's passphrase twice. In the HTML desktop app, stop capture first. The native dialog takes the copy's passphrase. The copy leaves the current project selected. In the classic app, capture can continue during a copy. That workflow takes a snapshot that includes committed WAL frames.

Run the operation from an open project on a local filesystem where SQLite can access the project's WAL and coordination sidecars. Save the verified copy on a local filesystem that supports atomic publication. You can then transfer the resulting file to removable media or another system.

To recover from the copy, transfer the single `.wiresiftx` file and open it in a WireSift build with a compatible runtime. Enter the copy's passphrase. For ordinary filesystem copies of an open project's original files, close the project first so SQLite can finish handling its sidecars.

## Backend

Use SQLCipher Community as the encrypted project backend. It retains SQLite transactions, indexes, keyset paging and WAL snapshots. SQLCipher encrypts database and journal pages using AES-256-CBC and authenticates each page with a separate HMAC-SHA512 key. Allow only keyed connections to encrypted files. Use the same backend for project creation, ordinary capture writes, restoring a project, and verifying encrypted backups. [SQLCipher design](https://www.zetetic.net/sqlcipher/design/)

A cryptography-library archive would encrypt a portable snapshot while leaving live SQLite files and journals in plaintext. SQLite field encryption would expose the remaining schema, indexes, and metadata and interfere with search. SQLCipher avoids an application-layer encryption format and protects the data as it is written.

## Local threat model

- Confidentiality and integrity cover stored page content in a locked or closed project and encrypted backup. Keep the 16-byte SQLCipher salt, file length, filesystem metadata, WAL framing, and SHM coordination metadata in the threat model. Stored size and timing can still reveal activity.
- Authentication detects modified page ciphertext when it is read or checked. A file holder can delete the project, substitute an older correctly keyed copy, or modify unprotected filesystem metadata. Protect exports, diagnostics, swap, dumps, and backups separately. A running unlocked application, device administrator, malware, or debugger with access to process memory can read captures or credentials.
- Encryption remains independent of proxy TLS keys, peer certificate details, device certificates, and network authentication. Use a user-supplied strong, unique passphrase for portability. Do not retain it in configuration, commands, environment variables, diagnostics, or project metadata. Native keyring convenience can be a later opt-in with a separate password or recovery workflow so projects remain portable. Losing the passphrase means losing access unless the owner has a tested recovery copy and its credential.
- Use SQLCipher's version 4 default crypto parameters. Feed a domain-prefixed passphrase to avoid accidental interpretation as SQLCipher's raw key syntax. Prefer `Connection.set_key()` and keep the exact Unicode sequence. Avoid logging the passphrase, SQL/expanded bind values, or exceptions containing credential material. Keep it in memory only for unlocked sessions and close both reader and writer when locking. SQLCipher protects internal cryptographic allocations, while Python objects cannot provide reliable zeroization. [SQLCipher API](https://www.zetetic.net/sqlcipher/sqlcipher-api/)

## Backend integration and remaining work

1. Retain the `Project` schema and migrations. Give the connection factory an explicit encrypted mode and a private in-memory credential. Key before page reads, assert `cipher_status=1` and HMAC enabled against the approved runtime, and validate application ID and schema while keyed. Wrong password or unreadable ciphertext gets a neutral unlock error. Opening with an unavailable cipher runtime fails before creating a project. Document availability in the platform packages that have verified it.
2. Keep the UI reader and capture writer on different keyed, thread-owned connections. Set per-connection `temp_store=MEMORY`, `trusted_schema=OFF`, foreign keys as needed, and `synchronous=FULL`. Use an audited build with memory temp storage and disabled extension loading or disable loader calls explicitly. Keep SQLite WAL on local filesystems and preserve main and sidecars for live or crash recovery. SQLCipher and Python's `sqlite3` have distinct exception classes, so translate backend errors into one storage contract. [SQLite write-ahead logging](https://sqlite.org/wal.html)
3. Use a single copy operation for conversion and backup. It opens the source read-only, takes a transaction snapshot, and writes directly into a keyed staging database in the destination directory. It restores the application ID and schema version, then reopens the staged file through the normal project opener. For an older schema, that opener migrates only the staged copy. The copy gets a fresh salt and its own passphrase. Protect the original plaintext project and any earlier copies separately. [SQLCipher export](https://www.zetetic.net/sqlcipher/sqlcipher-api/#sqlcipher_export), [SQLite write-ahead logging](https://sqlite.org/wal.html)
4. Verify page authentication, SQLite integrity and foreign keys before publication. WireSift rejects destinations already in use. Closing the workspace cancels in-progress copies before publication when possible. A failure to confirm directory durability after publishing leaves the verified file available and produces a distinct notice. After a successful backup, verify a recovery copy with the passphrase and keep the result in a private location.

The [copy tests](../tests/test_project_copy.py) exercise live snapshots, legacy migrations, corruption, password rejection, simulated interruption, destination collisions, disk limits, and publication failures. The [desktop smoke](../tests/gui_encryption_smoke.py) exercises conversion, backup, and reopen through the project menu. Native packaging CI creates a synthetic encrypted copy on macOS and checks the same exchange, note, and bookmark on Windows.

## Distribution

`sqlcipher3` 0.6.5 publishes CPython 3.12 wheels for glibc and musl Linux, universal2 and individual macOS architectures, and Windows x64, x86 and ARM64. The Linux x64 published wheel embeds SQLCipher 4.20.0 Community and OpenSSL 3.6.0. OpenSSL ended public support for the 3.6 series on November 1, 2026. Treat that downloaded wheel only as prototype evidence. Its installation retained the binding license and did not add separate SQLCipher or OpenSSL notices in wheel metadata. [PyPI distribution metadata](https://pypi.org/project/sqlcipher3/0.6.5/#files), [OpenSSL support notice](https://openssl-library.org/post/2026-11-01-eol34-36/)

Own the dependency pipeline. Pin and hash the binding source, upstream SQLCipher or its verified amalgamation, build tooling, and maintained patched OpenSSL 3.5 LTS or another supported provider. Package a compatible system-linked build for applicable Linux distributions and audited bundled builds for Windows and macOS. Verify the provider, compiled options, binary libraries, supported CPU architecture, installer signing, and upgrade compatibility on each OS. LTS status does not replace checking current patches. Preserve the binding license, SQLCipher Community's full license and application-visible notice, SQLite attribution, and OpenSSL licenses and notices as applicable. Maintain update cadence and reproducible artifact hashes. [Binding license](https://github.com/coleifer/sqlcipher3/blob/master/LICENSE), [SQLCipher license](https://www.zetetic.net/sqlcipher/license/), [OpenSSL license](https://openssl-library.org/source/license/)

## Linux evidence and reproduction

An early source probe on Linux with Python 3.12.14 exercised conversion and backup of synthetic projects, including a Unicode annotation and a commit still in the WAL. Those were isolated experiments. The checked-in suite covers shipped encrypted project creation, concurrent access, wrong passphrases, corruption, and interrupted writes. The [Linux runtime workflow](../.github/workflows/encrypted-linux-runtime.yml) records the package checks for Ubuntu 24.04 and Debian 13.

Run the source-pinned release build on one of those systems with `build-essential`, binutils, Perl, curl, the development headers for its system Python, and the Python venv package. The desktop smoke also needs Tk, Xvfb, xauth, and fonts. From the repository root, use a temporary directory for the wheel and test environment.

```bash
work=$(mktemp -d)
/usr/bin/python3 -m venv "$work/venv"
python="$work/venv/bin/python"
"$python" -m pip install --only-binary=:all: --require-hashes -r packaging/encryption/build-requirements.txt
CC=gcc bash packaging/encryption/build-linux-runtime.sh "$python" "$work/cipher"
"$python" -m pip install --no-deps --no-index "$work"/cipher/release/sqlcipher3-*.whl
"$python" -m unittest tests.test_project_encryption -v
xvfb-run -a "$python" -m tests.gui_encryption_smoke
```

The build produces wheel hashes, notices, the runtime probe, and dynamic-linkage evidence in `cipher/release`. The workflow also builds the base and ABI-specific add-on `.deb` files and checks them through the installed launcher on disposable systems.
