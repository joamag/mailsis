# Architecture

Mailsis is made of three servers, the SMTP, IMAP and web servers, that share the routing, the mailbox and the users of `mailsis-utils`. This document shows how the pieces fit together, how an email travels through them, and how the web server and its interface are built inside.

## Overview

<img src="../res/architecture.svg" alt="How the pieces of Mailsis fit together: the SMTP, web and IMAP servers, the routing and the mailbox they share, and the folder and database underneath" width="820" />

Email comes in through the SMTP server, from other servers and mail clients, and goes through the routing rules to its handler, which for `file_storage` writes it to the mailbox folder as an `.eml` file. The mailbox keeps an index of those files in the database, with their folders, flags and threads, and both the IMAP server and the web server read from it, so that a flag set in one shows up in the other.

The web server also writes email. Recipients of the local domains are handed to the routing rules, as if the email had come in over SMTP, and the others are delivered to the mail servers of their domain. Its own records, such as the sessions, the drafts and the emails waiting to leave, are kept in the same database.

| Piece | Crate | What it does |
| --- | --- | --- |
| SMTP server | `mailsis-smtp` | Takes email in, and hands each recipient to the routing |
| IMAP server | `mailsis-imap` | Serves the mailbox to mail clients |
| Web server | `mailsis-web` | Serves the interface and its API, and sends the emails written in it |
| Routing | `mailsis-utils` | Matches each recipient to a handler, through the transformers |
| Mailbox | `mailsis-utils` | Indexes the email of the mailbox folder, with its folders, flags and threads |

## Receiving and reading

<img src="../res/flow-receive.svg" alt="How an email received over SMTP reaches the web interface at once, and a mail client over IMAP" width="820" />

The SMTP server takes the email in and hands each recipient to the routing, which stores it in the mailbox folder, and only then tells the sender that it was accepted (1 to 4). The web server watches that folder, and when the folder of a user with the interface open changes, it waits 150 ms to gather what comes together and syncs their index (5 to 8). It then tells the browser with a server-sent event, and the browser reads the new page of conversations, with the new rows marked (9 to 12). A slower sync of every open mailbox, once a minute, covers the changes that the watcher may miss, as on some network file systems.

A mail client reads the same index over IMAP, which the IMAP server syncs when a folder is selected and on NOOP (13).

## Sending

<img src="../res/flow-send.svg" alt="How an email written in the web interface is held for Undo, released, and delivered" width="820" />

An email is built when it is sent, in place of its draft, and kept in the `.outbox` folder of the mailbox, held for 6 seconds, and the browser is told when it leaves (1 to 4). Until then, Undo really undoes, as nothing has left the server (5 and 6), and the files uploaded for it wait until it leaves, so that it can be sent again as it was.

The outbox worker claims the emails whose hold ended, for a minute, so that none is released twice, signs them with DKIM and keeps a copy in Sent (7 and 8). An email whose release stopped halfway, as when the server stopped, is claimed again once that minute is over, leaving out the recipients it already reached. Recipients of the local domains get theirs through the routing, and a delivery is recorded for each of the others (9 and 10). The delivery worker, which tries up to ten deliveries at once and two for each domain, so that a slow server leaves room for the others, looks up the mail servers of each domain, sends over `STARTTLS` when offered, and records what the server answered (11 to 13). A delivery that fails for a while is tried again, after 1, 5, 15, 30 and 60 minutes and then every hour, for up to 3 days, and the conversation shows where each email stands.

## Signing in

<img src="../res/flow-sign-in.svg" alt="How a user signs in to the web interface, and how every later request is checked" width="820" />

Users sign in with the same address and password as in SMTP and IMAP (1 to 5). Failed sign-ins are counted by address and by client, and once there are too many, even the right password is refused until the window passes. A session is a random token, given to the browser in a cookie that scripts can't read and other sites can't send, and stored only as its SHA-256, so that a copy of the database gives no session away (6 to 9). Behind a proxy, the client and whether it used HTTPS are read from the headers of the proxies listed in `web.trusted_proxies` only.

Every later request is checked against the session of its cookie, which ends when it expires, or when its user is removed or their password changes, once the web server starts again and reads the credentials, and one that changes something must also carry the CSRF token of the session in a header, which a form on another site can't set (10 to 15).

## The web server

<img src="../res/web-layers.svg" alt="The layers of the web server: routes lead to actions, actions use the services, and the services read and write through the data layer, beside the mailbox" width="820" />

The web server is split in layers, each calling only the ones below it, so that the rules don't depend on HTTP and only the data layer holds SQL.

| Layer | Folder | What it does |
| --- | --- | --- |
| Routes | `web/src/routes.rs` | Maps each path under `/api` to its action, serves the interface for the rest and adds the security headers |
| Actions | `web/src/actions` | Take the request apart, check the session and answer JSON |
| Services | `web/src/services` | Hold the rules: signing in, the uploads, holding and releasing the emails, the delivery, the events and the reading of emails |
| Data | `web/src/data` | Reads and writes the records of the web server, one module for each table |

An action calls the data layer itself when no rule stands between, as for the draft. The mailbox of `mailsis-utils` is used the same way, by the actions that read email and by the services that sync and store it. `main.rs` loads the configuration, builds the state shared by every request and starts the workers that run on their own: the outbox, the delivery and the watcher.

## The data

<img src="../res/data-model.svg" alt="The tables of the database, each with the module that reads and writes it, and how the records of the web server point to the email in the index" width="820" />

The database holds the index of the email and the records of the web server, created by the migrations of `mailsis-utils` in SQLite, MySQL or PostgreSQL. The `messages` table belongs to the mailbox, and every other table to a module of the data layer of the web server. The email itself stays in the mailbox folder, and so do the files waiting to be sent, in `.uploads`, and the emails held for Undo, in `.outbox`.

An email held in the outbox keeps its id once released, as the id of its copy in Sent, and each delivery points to that copy, so that a conversation shows where each of its emails stands.

## The interface

<img src="../res/interface.svg" alt="The layers of the web interface: pages build on templates, organisms, molecules and atoms, and only pages and organisms reach the state and the API client" width="820" />

The interface is a React and TypeScript project in `web/ui`, with its components in atomic levels, from the atoms to the templates. Pages put a screen together, with the state of `state` and the API client of `api`, and imports only point downwards: atoms, molecules and templates never import the state or the API, and the lint checks it. The state opens the stream of `/api/events`, so that new email comes in at once.
