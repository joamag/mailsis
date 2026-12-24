<div align="center">
  <img src="https://raw.githubusercontent.com/joamag/mailsis/master/res/logo-outline.svg" alt="Mailsis" width="430" />

  **Simple (yet efficient) [SMTP](https://datatracker.ietf.org/doc/html/rfc5321) and [IMAP](https://datatracker.ietf.org/doc/html/rfc3501) server 📬**
</div>

## Warning

**Mailsis has been written for educational purposes and shouldn't be taken too seriously.** Use it at your own risk!

## Description

Built on top of the powerful [Rust Programming Language](https://www.rust-lang.org/), Mailsis provides a safe and efficient implementation of the classic SMTP and IMAP protocols.

A message goes in through one server and comes out through the other. This is a real session, with the client in orange, and the message identifier and a header shortened:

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
- A web interface to read and write email in the browser, in a list, side by side or one at a time
- Delivery of the emails written in it to other mail servers, signed with DKIM and tried again for up to 3 days
- Folders, read and starred flags kept in SQLite, MySQL or PostgreSQL, the same for IMAP and the web interface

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

To read and write email in the browser instead, build the interface once ([Node.js](https://nodejs.org) 24 or newer) and run the web server:

```bash
(cd web/ui && npm ci && npm run build)
cargo run -p mailsis-web
```

Then open `http://127.0.0.1:8080` and sign in with one of the users of `passwords/example.txt`.

| Server | Crate | Default address | Encryption | Commands |
| --- | --- | --- | --- | --- |
| SMTP | [mailsis-smtp](https://crates.io/crates/mailsis-smtp) | `127.0.0.1:2525` | `STARTTLS` | `EHLO`, `HELO`, `STARTTLS`, `AUTH LOGIN`, `MAIL`, `RCPT`, `DATA`, `RSET`, `NOOP`, `QUIT` |
| IMAP | [mailsis-imap](https://crates.io/crates/mailsis-imap) | `127.0.0.1:1430` | `None` | `CAPABILITY`, `LOGIN`, `LIST`, `SELECT`, `EXAMINE`, `STATUS`, `CREATE`, `SEARCH`, `FETCH`, `UID FETCH`, `NOOP`, `LOGOUT` |
| Web | `mailsis-web` | `127.0.0.1:8080` | `TLS`, optional | The interface, and its JSON API under `/api` |

## Architecture

<img src="https://raw.githubusercontent.com/joamag/mailsis/master/res/architecture.svg" alt="How the pieces of Mailsis fit together: the SMTP, web and IMAP servers, the routing and the mailbox they share, and the folder and database underneath" width="820" />

The SMTP, IMAP and web servers share the routing, the mailbox and the users of `mailsis-utils`. Email that comes in over SMTP is stored in the mailbox folder, indexed in the database and read through IMAP or the web interface, and the emails written in the interface go out through the same routing, or to the mail servers of their domain. See [the architecture](https://github.com/joamag/mailsis/blob/master/docs/architecture.md) for how an email travels through them, and how the web server and its interface are built inside.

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
| `email_auth` | Verifies SPF, DKIM and DMARC, adds the `Authentication-Results` header, and can refuse what fails | `email-auth` |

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
| `smtp.hostname` | `localhost` | | Name the server gives in its greeting, and in the headers it adds |
| `smtp.auth_required` | `false` | | Require credentials before sending, which a single routing rule can also ask for |
| `smtp.users_only` | `false` | | Refuse the emails for anyone who isn't a user, which a single routing rule can also ask for |
| `smtp.max_size` | `36700160` | | Largest email accepted, in bytes |
| `smtp.trusted_proxies` | `[]` | | Addresses of the proxies in front, which tell the address of the client with the PROXY protocol |
| `smtp.aliases` | | | Users who receive the emails of other addresses, such as `postmaster@example.com` |
| `smtp.auth.credentials_file` | `passwords/example.txt` | | Users allowed in, one `user:password` per line, nobody without the file |

An email is accepted once it is stored on the disk, and never in part. The emails that arrive together share the wait for the disk, so many connections store far more than one. With `sync = false` in a `file_storage` handler nothing waits for it, which is many times faster for a single connection, and the emails of the last seconds are lost in a power cut. Users sign in after `STARTTLS` only, and wait 15 minutes after too many wrong passwords. A client has at most 20 sessions at once, and a session ends after 20 refused commands.

### Receiving email for a domain

By default the server accepts email for any address, which suits a machine of one's own. To receive the email of a domain, take in only what is for its users, and check who sent it:

```toml
[smtp]
host = "::"
port = 25
hostname = "mail.example.com"
users_only = true

[smtp.tls]
cert = "certs/mail.example.com.cert.pem"
key = "certs/mail.example.com.key.pem"

[smtp.aliases]
"postmaster" = "ana@example.com"
"postmaster@example.com" = "ana@example.com"
"abuse@example.com" = "ana@example.com"

[[smtp.routing.transformers]]
type = "email_auth"
reject = true
```

The host `::` takes connections over IPv4 and IPv6, and in the Docker images it is set with `-e HOST=::`, as their `HOST` takes the place of the one in the file. The users of the credentials file are the addresses of the domain, such as `ana@example.com`. The `email_auth` transformer requires the `email-auth` cargo feature, which the Docker images have. It adds the result of SPF, DKIM and DMARC to each email and, with `reject`, refuses the ones that fail DMARC when the domain of their sender asks for that. When the DNS of that domain doesn't answer, the email is refused for the moment, and its server sends it again later. Behind a proxy, set `trusted_proxies` and have the proxy send version 1 of the PROXY protocol, or every email seems to come from the proxy and SPF fails.

Other servers find yours, and trust what it sends, through the DNS records of the domain:

| Record | Name | Value |
| --- | --- | --- |
| `MX` | `example.com` | `10 mail.example.com.` |
| `A` and `AAAA` | `mail.example.com` | The addresses of the server |
| `PTR` | The addresses of the server | `mail.example.com.` |
| `TXT` | `example.com` | `v=spf1 mx -all` |
| `TXT` | `mailsis._domainkey.example.com` | `v=DKIM1; k=rsa; p=` and the public key of `[delivery.dkim]` |
| `TXT` | `_dmarc.example.com` | `v=DMARC1; p=none; rua=mailto:postmaster@example.com`, and `p=reject` once its reports show nothing wrong |

Emails to other domains are sent from the web interface, as described in [Web Interface](#web-interface). With `users_only` the SMTP server refuses them, even from a user who signed in, who can only write to the other users, and only as themselves or as an alias of theirs.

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

Authentication uses the credentials file of the SMTP server, from the same `config.toml`, and messages are read from `mailbox/`. It lists the Inbox, Later, Sent, Archive and Trash folders, with the read and starred flags of the web interface.

## Web Interface

Run the web server from the workspace root, once the interface is built:

```bash
cargo run -p mailsis-web
```

It serves the interface built in `web/ui/dist` and its API, and signs users in with the same credentials as the SMTP and IMAP servers. Emails are read from the mailbox folder, with their folders and flags kept in the database of `[mailbox]`, and new mail shows up as soon as it arrives.

| Setting | Default | Override | Meaning |
| --- | --- | --- | --- |
| `web.host` | `127.0.0.1` | `WEB_HOST` | Address to bind |
| `web.port` | `8080` | `WEB_PORT` | Port to listen on |
| `web.ui` | `web/ui/dist` | | The built interface |
| `web.tls` | | | Certificate and key to serve HTTPS, plain HTTP without them |
| `web.trusted_proxies` | `[]` | | Addresses of the proxies in front, whose `X-Forwarded-For` and `X-Forwarded-Proto` headers are trusted |
| `mailbox.database` | `sqlite://mailbox/mailsis.db?mode=rwc` | | SQLite, or MySQL and PostgreSQL with the `mysql` and `postgres` features |

Emails written in the interface wait 6 seconds before they leave, so that they can be undone. Recipients of the local domains are delivered through the routing rules, like any email the SMTP server takes in, and the others go to the mail servers of their domain, over `STARTTLS` when offered, and signed with DKIM when `[delivery.dkim]` names a key. A delivery that fails is tried again for up to 3 days, and the interface tells where each email stands. See `[delivery]` in `config.example.toml` for every option.

The interface is a React and TypeScript project in `web/ui`. Run it with live reloading, next to the web server, which answers its API:

```bash
cd web/ui
npm ci
npm run dev
```

| Command | What it does |
| --- | --- |
| `npm run build` | Builds the interface into `dist` |
| `npm test` | Runs the tests |
| `npm run test:coverage` | Runs the tests, with their coverage |
| `npm run lint` | Lints the code |
| `npm run storybook` | Shows every component on its own, in Storybook |

## Docker

The `joamag/mailsis` image, and its smaller Alpine version `joamag/mailsis:minimal`, hold the three servers. Start them on a volume they share, where the emails are kept:

```bash
docker run -d -p 2525:2525 -v mailsis:/usr/local/bin/mailbox joamag/mailsis
docker run -d -p 1430:1430 -v mailsis:/usr/local/bin/mailbox joamag/mailsis mailsis-imap
docker run -d -p 8080:8080 -v mailsis:/usr/local/bin/mailbox joamag/mailsis mailsis-web
```

They start without any other file, taking in emails that nobody can read yet, as the image comes with no users. Write them in a file, one `user:password` per line, and mount it in every server, along with whatever else you want to change:

```bash
docker run -d -p 1430:1430 \
  -v mailsis:/usr/local/bin/mailbox \
  -v ./users.txt:/usr/local/bin/passwords/example.txt:ro \
  -v ./config.toml:/usr/local/bin/config.toml:ro \
  joamag/mailsis mailsis-imap
```

| Path in `/usr/local/bin` | Without it | Meaning |
| --- | --- | --- |
| `mailbox` | A new volume for each container | The emails and their database |
| `passwords/example.txt` | Nobody can sign in | Users allowed in |
| `config.toml` | The defaults | The configuration, the same for the three servers |
| `certs` | The certificate of this repository | `server.cert.pem` and `server.key.pem`, for `STARTTLS` |

The servers run as the user `10001`, which has to be able to write to the folder used as `mailbox`, when it is one of the host, and to read the other files. The key of the certificate that comes with the image is public, so mount your own before using it for anything but tests.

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
