<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/joamag/mailsis/master/res/logo-dark.svg" />
    <img src="https://raw.githubusercontent.com/joamag/mailsis/master/res/logo.svg" alt="Mailsis" width="420" />
  </picture>

  **Simple (yet efficient) [SMTP](https://datatracker.ietf.org/doc/html/rfc5321) and [IMAP](https://datatracker.ietf.org/doc/html/rfc3501) server 📬**
</div>

## Warning

**Mailsis has been written for educational purposes and shouldn't be taken too seriously.** Use it at your own risk!

## Description

Built on top of the powerful [Rust Programming Language](https://www.rust-lang.org/), Mailsis provides a safe and efficient implementation of the classic SMTP and IMAP protocols.

A message goes in through one server and comes out through the other. This is a real session, with the client in orange and the message identifier shortened:

<img src="https://raw.githubusercontent.com/joamag/mailsis/master/res/demo.svg" alt="A message sent over SMTP and read back over IMAP" width="760" />

### Features

- Simple and efficient SMTP server
- Powerful IMAP server
- Authentication with [SASL](https://datatracker.ietf.org/doc/html/rfc4422)
- Encrypted SMTP sessions with [STARTTLS](https://datatracker.ietf.org/doc/html/rfc3207)
- Mailbox storage, with support for multiple users
- File-system based, allowing for easy integration with existing systems
- Routing of incoming emails by address or domain, to local storage or to a [Redis](https://redis.io) queue
- Optional verification of SPF, DKIM and DMARC for incoming emails

## Quick Start

Clone the repository and run the SMTP server:

```bash
git clone https://github.com/joamag/mailsis.git
cd mailsis
cargo run -p mailsis-smtp
```

In a second terminal, run the IMAP server:

```bash
cargo run -p mailsis-imap
```

Then, from a third one, send an email with an attachment and read it back:

```bash
python smtp/examples/smtp_client.py
python imap/examples/imap_client.py
```

| Server | Crate | Default address | Encryption | Commands |
| --- | --- | --- | --- | --- |
| SMTP | [mailsis-smtp](https://crates.io/crates/mailsis-smtp) | `127.0.0.1:2525` | `STARTTLS` | `EHLO`, `HELO`, `STARTTLS`, `AUTH LOGIN`, `MAIL`, `RCPT`, `DATA`, `RSET`, `QUIT` |
| IMAP | [mailsis-imap](https://crates.io/crates/mailsis-imap) | `127.0.0.1:1430` | `None` | `CAPABILITY`, `LOGIN`, `LIST`, `SELECT`, `EXAMINE`, `STATUS`, `CREATE`, `SEARCH`, `FETCH`, `UID FETCH`, `NOOP`, `LOGOUT` |

## How it works

<img src="https://raw.githubusercontent.com/joamag/mailsis/master/res/routing.svg" alt="How Mailsis routes a message, from the SMTP server to a handler and back out through the IMAP server" width="820" />

Every recipient of a message is matched against the routing rules, from the most to the least specific, and the first one that matches picks the handler. The message then goes through the transformers on its way to that handler, and whatever lands in the mailbox folder is served by the IMAP server. Recipients that match a `reject` handler are refused right away, before any content is sent.

| Rule | Example | Matches |
| --- | --- | --- |
| Exact address | `address = "alerts@example.com"` | A single recipient |
| Domain | `domain = "example.com"` | Every recipient of the domain |
| Wildcard domain | `domain = "*.example.com"` | Every recipient of the domain and of its subdomains |
| Catch-all | `domain = "*"` | Every recipient not matched above |

| Handler | What it does | Cargo feature |
| --- | --- | --- |
| `file_storage` | Stores the message in the mailbox folder, with its metadata in SQLite | |
| `redis` | Pushes the message to a Redis queue as a JSON object | `redis` |
| `reject` | Refuses the recipient, with `550 Relay access denied` by default | |

| Transformer | What it does | Cargo feature |
| --- | --- | --- |
| `message_id` | Ensures that the message has a `Message-ID` header | |
| `email_auth` | Verifies SPF, DKIM and DMARC, and adds the `Authentication-Results` header | `email-auth` |

## SMTP Server

Run the SMTP server from the workspace root:

```bash
cargo run -p mailsis-smtp
```

Configuration is loaded from `config.toml` by default. See `config.example.toml` for every option, explained.

| Setting | Default | Override | Meaning |
| --- | --- | --- | --- |
| Config file | `config.toml` | `MAILSIS_CONFIG` | Path to the configuration file |
| `smtp.host` | `127.0.0.1` | `HOST` | Address to bind |
| `smtp.port` | `2525` | `PORT` | Port to listen on |
| `smtp.auth_required` | `false` | | Require credentials before sending, which a single routing rule can also ask for |
| `smtp.auth.credentials_file` | `passwords/example.txt` | | Users allowed in, one `user:password` per line |

### Redis Routing

Mailsis SMTP can route incoming emails to a Redis queue instead of (or in addition to) local file storage. This requires the `redis` cargo feature and a running Redis instance.

Build with the `redis` feature:

```bash
cargo build -p mailsis-smtp --features redis
```

Start a Redis server (e.g. via Docker):

```bash
docker run -d --name redis -p 6379:6379 redis
```

Configure `config.toml` to define a Redis handler and routing rules:

```toml
[smtp.handlers.local]
type = "file_storage"
path = "mailbox"
metadata = true

[smtp.handlers.redis_queue]
type = "redis"
url = "redis://127.0.0.1:6379"
queue = "incoming_emails"

[smtp.routing]
default = "local"

# Route all emails for example.com to Redis
[[smtp.routing.rules]]
domain = "example.com"
handler = "redis_queue"
```

Run the SMTP server:

```bash
cargo run -p mailsis-smtp --features redis
```

Send an email to a routed address and verify it lands in Redis:

```bash
redis-cli LRANGE incoming_emails 0 -1

# Or, if Redis is running in Docker:
docker exec redis redis-cli LRANGE incoming_emails 0 -1
```

Each message is pushed as a JSON object with `message_id`, `from`, `to`, `subject`, and `body` fields. See `config.example.toml` for the full set of routing options (per-address, per-domain, and wildcard domain rules).

## IMAP Server

Run the IMAP server from the workspace root:

```bash
cargo run -p mailsis-imap
```

By default, the IMAP server listens on `127.0.0.1:1430`. You can override the bind address with `HOST` and `PORT` environment variables.

Authentication uses `passwords/example.txt` and messages are read from `mailbox/`.

## Examples

> Note: Start the SMTP/IMAP servers before running the example clients. The example credentials in `passwords/example.txt` include `sender@localhost:password` and `recipient@localhost:password`.

SMTP Python client (sends a test email with an attachment):

```bash
python smtp/examples/smtp_client.py
```

SMTP Rust clients:

```bash
cargo run -p mailsis-smtp --example smtp_client
```

```bash
cargo run -p mailsis-smtp --example smtp_raw
```

The `smtp_client` example validates TLS using `certs/ca.cert.pem`. The `smtp_raw` example can optionally take a file path to send as an attachment.

IMAP Python client (reads the latest email from INBOX):

```bash
python imap/examples/imap_client.py
```

## License

Mailsis is currently licensed under the [Apache License, Version 2.0](http://www.apache.org/licenses/).

## Build Automation

[![Build Status](https://github.com/joamag/mailsis/workflows/Main%20Workflow/badge.svg)](https://github.com/joamag/mailsis/actions)
[![crates Status](https://img.shields.io/crates/v/mailsis-smtp)](https://crates.io/crates/mailsis-smtp)
[![crates Status](https://img.shields.io/crates/v/mailsis-imap)](https://crates.io/crates/mailsis-imap)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://www.apache.org/licenses/)
