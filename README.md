# CSEN 503 - Real-Time Client-Server Messaging System

A real-time chat application. One laptop runs a Java server, and each
team member's phone joins as a client through its web browser over the
same Wi-Fi network. Nothing is installed on the phones.

## Team (Tutorial 21)

| Name | ID |
|---|---|
| Muhammed Elkady | 64-28678 |
| Aly Samy | 64-9707 |
| Seif Ramy | 64-10158 |
| Youssef Abbas | 64-3153 |

## Features

- Private chats, group chats and a broadcast chat (ALL), each with its own log
- Two application-layer protocols over TCP: LINE_V1 (pipe-delimited) and JSON_V1 (one JSON object per line)
- Offline sync: messages sent while a phone is offline appear when it reconnects
- Live server metrics: active connections, total messages, throughput, average latency
- Additional feature 1: user registration and login, with persistent storage of accounts and history
- Additional feature 2: group chat with creator controls (add, remove, delete)

## Requirements

- A JDK (Java 8 or newer) on the laptop
- The laptop and all phones on the same Wi-Fi network or hotspot

## How to run

1. Clone the repository and open a terminal in its root folder.
2. Compile:

   ```
   javac -d out src/networks/*.java
   ```

3. Start the server:

   ```
   java -cp out networks.server
   ```

   It prints: `[SERVER] Starting CSEN 503 Messaging Server on port 12345...`
4. Find the laptop's IP address (`ipconfig` on Windows, `hostname -I` on Linux).
5. On each phone, open `http://<laptop-ip>:12345` in the browser.
6. Register or log in, then pick a chat.

Stop the server with Ctrl+C. Accounts and history are saved in the
`csen503_data` folder and are loaded again on the next start.

## Project structure

All source files are in `src/networks` (Java package `networks`).

| File | Responsibility |
|---|---|
| `server.java` | Entry point, shared state, message routing and delivery queues |
| `ClientHandler.java` | One thread per connection, LINE_V1 and JSON_V1 parsing |
| `ClientSession.java` | State of one socket client |
| `ChatMessage.java` | A message and its two wire encodings |
| `GroupRoom.java` | A group: members and message log |
| `UserAccount.java` | Accounts, login, groups and saving to disk |
| `WebClientInfo.java` | Web client, HTTP interface and metrics |

## Report

The design report is `CSEN503_design_report.pdf` in the root of this repository.
