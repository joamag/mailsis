# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

* Added the Mailsis logo, a hot-air balloon shaped like an envelope, shown in the README
* Added a web interface to read and write email in the browser - [#21](https://github.com/joamag/mailsis/issues/21)
* Added delivery of the emails written in it to other mail servers, signed with DKIM - [#21](https://github.com/joamag/mailsis/issues/21)
* Added folders and read and starred flags, shared by the IMAP server and the web interface - [#21](https://github.com/joamag/mailsis/issues/21)
* Added the option to accept only the emails for known users, and aliases for addresses such as postmaster - [#25](https://github.com/joamag/mailsis/issues/25)
* Added the option to refuse the emails that fail DMARC when the domain of their sender asks for it - [#25](https://github.com/joamag/mailsis/issues/25)
* Added a check that who signs in to the SMTP server only sends as themselves, where only known users are accepted - [#25](https://github.com/joamag/mailsis/issues/25)
* Added limits to the size of an email, the time of a session and the failed sign-ins of the SMTP server - [#25](https://github.com/joamag/mailsis/issues/25)
* Added support for the PROXY protocol to the SMTP server, so that it knows who connects through a proxy - [#25](https://github.com/joamag/mailsis/issues/25)
* Added the option to accept emails without waiting for the disk - [#25](https://github.com/joamag/mailsis/issues/25)
* Added support for clients that send several SMTP commands at once - [#25](https://github.com/joamag/mailsis/issues/25)
* Added the SPF, DKIM and DMARC checks to the Docker images - [#25](https://github.com/joamag/mailsis/issues/25)
* Added a description of the architecture, with diagrams of how the servers fit together and how email travels through them - [#21](https://github.com/joamag/mailsis/issues/21)

### Changed

* Raised the minimum supported Rust version to 1.89
* Made the IMAP server list the Inbox, Later, Sent, Archive and Trash folders - [#21](https://github.com/joamag/mailsis/issues/21)
* Made the IMAP server need the database of the mailbox to start, and pick up new email on SELECT and NOOP - [#21](https://github.com/joamag/mailsis/issues/21)
* Made the IMAP server mark an email read once its body is fetched - [#21](https://github.com/joamag/mailsis/issues/21)
* Made the SMTP server record how each email was received and where it was routed - [#21](https://github.com/joamag/mailsis/issues/21)
* Made the SMTP server store many times more emails a second, with the metadata written in the background - [#25](https://github.com/joamag/mailsis/issues/25)
* Made the checks of who sent an email ask the DNS for everything at once - [#25](https://github.com/joamag/mailsis/issues/25)
* Made the SMTP server accept an email only once it is stored - [#25](https://github.com/joamag/mailsis/issues/25)
* Made the SMTP server greet with its configured name, in place of localhost - [#25](https://github.com/joamag/mailsis/issues/25)
* Made the SMTP server take passwords over an encrypted connection only - [#25](https://github.com/joamag/mailsis/issues/25)
* Made the servers start without a credentials file, with nobody able to sign in - [#19](https://github.com/joamag/mailsis/issues/19)
* Made the IMAP server take its users from the credentials file of the configuration - [#19](https://github.com/joamag/mailsis/issues/19)
* Redesigned the README, with a sample session and a diagram of how emails are routed
* Titles in the steps of the CI workflows
* Bumped the Docker actions of the CI workflows to their latest major versions

### Fixed

* Fixed the build failing against the latest rustls release
* Fixed the SMTP server crashing at startup when built with email authentication support
* Fixed the IMAP session ending when a client fetches past the last email
* Fixed emails with folded headers, as nearly all of them have, being stored damaged - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed emails with text that isn't UTF-8 being stored damaged - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed emails keeping the dot added while sending them to the lines that start with one - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed the connection hanging after an email with nothing in it - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed an email replacing another one with the same identifier, when the identifiers are taken from the emails - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed the IMAP server telling a wrong size for the emails - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed half an email being stored when the connection was lost - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed the sender of an email being able to forge the results of its checks - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed the delivery of large emails to other servers stopping before their end - [#25](https://github.com/joamag/mailsis/issues/25)
* Fixed the servers of the Docker images failing to start without extra files - [#19](https://github.com/joamag/mailsis/issues/19)
* Fixed the emails of the Docker images being lost, by keeping them in a volume - [#19](https://github.com/joamag/mailsis/issues/19)
* Fixed the IMAP server of the Docker images listening on the port of the SMTP server - [#19](https://github.com/joamag/mailsis/issues/19)

## [0.2.4] - 2026-04-24

### Changed

* Split the docker build workflow into a fast-track amd64 job and the existing multi-arch job, both calling a reusable `dockerx-build.yml` workflow (native amd64 images no longer wait on QEMU-emulated arches)
* Published `latest-amd64` and `minimal-amd64` tags from the fast-track job; legacy `latest` and `minimal` multi-arch tags are preserved
* Enabled SLSA provenance (`mode=max`) and SPDX SBOM attestations on every pushed image
* Both Docker images now run as a non-root `mailsis` user (uid/gid 10001) with a `USER` directive, instead of running as root

## [0.2.3] - 2026-04-24

### Added

* Added `MatchType::CatchAll` variant and `domain = "*"` syntax for catch-all routing rules (matches any recipient, evaluated after all other match types)
* Documented `domain = "*"` catch-all rule usage in `config.example.toml` and `config.toml`

## [0.2.2] - 2026-04-24

### Added

* Added unit tests for SMTP authentication failure with username and AUTH LOGIN initial-response dispatch
* Added `RejectHandler`, a void `MessageHandler` that refuses delivery with a configurable SMTP reply
* Added `reject` variant to `HandlerConfig` for TOML-based configuration of reject handlers (with `code` and `message` fields)
* Added `HandlerError::Rejected` variant to carry rejection messages through the handler pipeline
* Added `MessageHandler::reject_reply` hook and `MessageRouter::rejection_for` for SMTP-time rejection probing
* Added `RCPT TO`-time reject check so clients receive rejections before `DATA`
* Documented `reject` handler usage in `config.example.toml` and `config.toml`

## [0.2.1] - 2026-02-01

### Changed

* Updated `README.md` references in multiple `Cargo.toml` files

## [0.2.0] - 2026-01-31

### Added

* Added per-rule `auth_required` override in routing configuration (per-recipient authentication at RCPT TO time)
* Added `MessageRouter::resolve_auth_required()` for recipient-based auth resolution with global fallback
* Added `MessageTransformer` trait for pluggable email transformation pipeline
* Added `MessageIdTransformer` that injects or syncs RFC 5322 `Message-ID` headers
* Added `EmailAuthTransformer` for SPF, DKIM, and DMARC verification with `Authentication-Results` header injection
* Added `TransformerConfig` enum for TOML-based transformer configuration
* Added per-rule transformer overrides in routing configuration (rule-level transformers override defaults)
* Added default transformers in `RoutingConfig` applied to all routed messages
* Added `IncomingMessage` struct for SMTP DATA aggregation with multi-recipient support
* Added `parse_raw_headers()` function for ordered header extraction from raw email
* Added structured logging with `tracing` and `tracing-subscriber` (env-filter support via `RUST_LOG`)
* Added detailed SMTP session logging: connection lifecycle, authentication, envelope (MAIL FROM/RCPT TO/DATA), routing dispatch, and handler registration
* Added internal logging to `FileStorageHandler` and `RedisQueueHandler` (initialization, success, errors)
* Added advanced Python SMTP client example (`smtp/examples/smtp_advanced.py`) with CLI options for addresses, content, attachments, TLS, auth, and priority
* Added module-level documentation to all Python examples (`smtp_client.py`, `smtp_advanced.py`, `imap_client.py`)
* Added Redis routing documentation to README with Docker usage examples
* Added modular authentication system with `AuthEngine` trait
* Added `MemoryAuthEngine` for in-memory credential storage
* Added `AuthError` enum for authentication error handling
* Added modular storage system with `StorageEngine` trait
* Added `FileStorageEngine` for filesystem-based email storage
* Added `MemoryStorageEngine` for in-memory email storage (useful for testing)
* Added `EmailMessage` struct for representing email messages
* Added `StorageError` enum for storage error handling
* Added IMAP credential verification (previously accepted any login)
* Added `RSET` command support to SMTP server
* Added Python SMTP client example (`smtp/examples/smtp_client.py`)
* Added `passwords/example.txt` file for test credentials
* Added unit tests for the SMTP server
* Added unit tests for `MemoryAuthEngine`
* Added unit tests for `FileStorageEngine`
* Added unit tests for `MemoryStorageEngine`
* Documented how to run the SMTP/IMAP servers and example clients in the README
* Added `MessageHandler` trait for pluggable email processing backends
* Added `FileStorageHandler` wrapping `FileStorageEngine` for the handler pipeline
* Added `RedisQueueHandler` for pushing JSON-serialized emails to a Redis list (feature-gated behind `redis`)
* Added `MessageRouter` with per-address, per-domain, and wildcard domain routing rules
* Added TOML-based configuration system (`config.toml`) for SMTP server settings, handlers, and routing
* Added `config.example.toml` with documented configuration examples

### Changed

* Restructured `EmailMessage` with structured headers (`Vec<(String, String)>`), separate `body` (RFC 5322 body), cached `raw` serialization, and immutable `original_raw` for DKIM verification
* Renamed `EmailMessage.body` field to `raw()` method and added `body()` for RFC 5322 body content after headers
* Moved `FileStorageHandler` from `handler.rs` to `handlers/file_storage.rs` module
* Moved `EmailAuthTransformer` and `MessageIdTransformer` into `transformers/` submodule
* `MessageTransformer::apply()` is now a static trait method that calls `rebuild()` once after all transformers run
* Replaced `println!`/`eprintln!` with structured `tracing` macros (`info!`, `debug!`, `warn!`, `error!`) in both SMTP and IMAP servers
* `AuthEngine::authenticate` now returns `AuthResult<()>` instead of `AuthResult<bool>`, with `AuthError::InvalidCredentials` for wrong password and `AuthError::UserNotFound` for non-existent users
* `MemoryAuthEngine::from_file` now returns `io::Result<Self>` and fails explicitly when the file cannot be read, instead of silently returning an empty credential store
* SMTP server now uses `AuthEngine` trait for authentication
* SMTP server now uses `StorageEngine` trait for email storage
* IMAP server now uses `AuthEngine` trait for authentication
* IMAP server now uses `StorageEngine` trait for email retrieval
* SMTP server now uses `MessageRouter` for configurable email routing instead of direct `FileStorageEngine` calls
* SMTP `MAIL FROM` and `RCPT TO` parsing is now case-insensitive (RFC 5321 compliance)
* Improved IMAP SELECT/EXAMINE error handling for non-existent mailboxes
* Performance: Avoid `to_uppercase()` allocation in SMTP prefix matching
* Performance: Pre-allocate email body buffer (64KB) and use fixed-size sliding window
* Performance: Remove unnecessary `line.clone()` in SMTP `read_command`
* Performance: Avoid String allocation in credential comparison
* Performance: Cache `crate_root` and `safe_username` in IMAP session

### Fixed

* Fixed deprecated `set_linger` usage in SMTP server
* Fixed IMAP returning OS error when mailbox directory doesn't exist
