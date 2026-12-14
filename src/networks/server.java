package networks;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

    
    
    public class server{
    public static final int PORT = 12345;
    private static final long ACTIVE_WINDOW_MS = 10_000L;
    static final long WEB_SESSION_IDLE_TIMEOUT_MS = TimeUnit.HOURS.toMillis(12);

    static final Path DATA_DIR = Paths.get("csen503_data");
    static final Path USERS_FILE = DATA_DIR.resolve("users.txt");
    static final Path STATE_FILE = DATA_DIR.resolve("state.ser");

    // --- Telemetry & Sequence Counters ---
    static final AtomicLong totalMessages = new AtomicLong(0);
    static final AtomicLong totalBytes = new AtomicLong(0);
    static final AtomicLong totalLatencyMs = new AtomicLong(0);
    static final AtomicLong latencySamples = new AtomicLong(0);
    static final AtomicLong seqCounter = new AtomicLong(0);
    static final AtomicLong gidCounter = new AtomicLong(0);
    static final AtomicLong sidCounter = new AtomicLong(0);
    static final AtomicLong connCounter = new AtomicLong(0);
    static final long startTimeMs = System.currentTimeMillis();

    static final SecureRandom RNG = new SecureRandom();

    // --- Authentication & Session State ---
    static final ConcurrentHashMap<String, UserAccount> registeredUsers = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, String> webSessions = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, Long> webSessionLastSeen = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, WebClientInfo> activeWebClients = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, ClientSession> socketConnections = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, ClientSession> sessions = new ConcurrentHashMap<>();
    static final Set<String> knownUsers = ConcurrentHashMap.newKeySet();

    // --- Messaging Logs, Offline Queues & Groups ---
    static final ConcurrentHashMap<String, List<ChatMessage>> userLogs = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, ConcurrentLinkedQueue<ChatMessage>> offlineQueues = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, GroupRoom> groups = new ConcurrentHashMap<>();
    static final List<ChatMessage> groupMessages = Collections.synchronizedList(new ArrayList<>());

    public static void main(String[] args) {
        System.out.println("[SERVER] Starting CSEN 503 Messaging Server on port " + PORT + "...");
        UserAccount.loadPersistedData();

        Thread consoleThread = new Thread(() -> {
            try (Scanner scanner = new Scanner(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
                while (scanner.hasNextLine()) {
                    String line = scanner.nextLine();
                    if (!line.trim().isEmpty()) {
                        routeMessage("server", "ALL", line, "LINE_V1", System.currentTimeMillis());
                        System.out.println("[CONSOLE] Sent broadcast: " + line);
                    }
                }
            }
        }, "Console-Thread");
        consoleThread.setDaemon(true);
        consoleThread.start();

        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            serverSocket.setReuseAddress(true);
            while (true) {
                Socket clientSocket = serverSocket.accept();
                clientSocket.setTcpNoDelay(true);
                clientSocket.setKeepAlive(true);
                new ClientHandler(clientSocket).start();
            }
        } catch (IOException e) {
            System.err.println("[SERVER] Fatal socket error: " + e.getMessage());
        }
    }

    static void touchWebSession(String sid, String userId, String clientIp) {
        if (sid == null || sid.isEmpty()) return;

        long now = System.currentTimeMillis();

        String safeUser = (userId == null || userId.trim().isEmpty())
                ? "web_user"
                : userId.trim();

        if (!"server".equalsIgnoreCase(safeUser)
                && !safeUser.startsWith("guest-")) {
            knownUsers.add(safeUser);
        }

        WebClientInfo info = activeWebClients.compute(sid, (key, existing) -> {
            if (existing == null) {
                return new WebClientInfo(sid, clientIp, safeUser, now);
            }

            existing.userId = safeUser;
            existing.lastSeenMs = now;
            return existing;
        });

        System.out.println(
            "[WEB-SESSION] sid=" + info.sid
            + " | user=" + info.userId
            + " | ip=" + info.ip
            + " | totalWebSessions=" + activeWebClients.size()
        );
    }





    static int getActiveConnectionsCount() {

        long now = System.currentTimeMillis();

        // Remove expired browser sessions.
        activeWebClients.entrySet().removeIf(entry -> {
            WebClientInfo w = entry.getValue();

            return w == null
                    || w.sid == null
                    || now - w.lastSeenMs > ACTIVE_WINDOW_MS;
        });

        // Count active TCP connections.
        int socketCount = 0;

        for (ClientSession s : socketConnections.values()) {

            if (s == null || !s.online || s.socket == null) {
                continue;
            }

            if (!s.socket.isClosed() && s.socket.isConnected()) {
                socketCount++;
            }
        }

        // Each SID represents one browser session.
        int webCount = activeWebClients.size();

        int total = socketCount + webCount;

        System.out.println(
            "\n========== CONNECTION DIAGNOSTICS =========="
            + "\nActive TCP connections: " + socketCount
            + "\nActive browser sessions: " + webCount
            + "\nTOTAL DISPLAY COUNT: " + total
            + "\nTCP registry size: " + socketConnections.size()
            + "\nBrowser registry size: " + activeWebClients.size()
            + "\nAuthenticated users: " + sessions.size()
            + "\n============================================="
        );

        return total;
    }



    static List<String> getActiveAndKnownUsers() {
        long now = System.currentTimeMillis();
        activeWebClients.entrySet().removeIf(entry -> (now - entry.getValue().lastSeenMs) > ACTIVE_WINDOW_MS);

        LinkedHashSet<String> list = new LinkedHashSet<>();
        for (WebClientInfo w : activeWebClients.values()) {
            if (w.userId != null && !w.userId.isEmpty() && registeredUsers.containsKey(w.userId)) {
                list.add(w.userId);
            }
        }
        for (Map.Entry<String, ClientSession> e : sessions.entrySet()) {
            if (e.getValue() != null && e.getValue().online && e.getValue().socket != null && !e.getValue().socket.isClosed()) {
                list.add(e.getKey());
            }
        }
        for (String u : registeredUsers.keySet()) {
            if (!"server".equals(u)) {
                list.add(u);
            }
        }
        for (String u : knownUsers) {
            if (!"server".equals(u)) {
                list.add(u);
            }
        }
        return new ArrayList<>(list);
    }

    static void authenticateSocketSession(ClientSession session, String username) {
        String clean = username == null ? "" : username.trim();
        if (clean.isEmpty() || !registeredUsers.containsKey(clean)) return;
        boolean identityChanged = !session.authenticated || !clean.equals(session.userId);
        if (session.authenticated && identityChanged) {
            sessions.remove(session.userId, session);
        }
        if (identityChanged) {
            session.lastAckSeq.set(0);
            session.highestSentSeq.set(0);
            session.sentSeqs.clear();
        }
        session.userId = clean;
        session.authenticated = true;
        knownUsers.add(clean);
        registerSession(session);
    }

    public static void routeMessage(String from, String to, String body, String protocol, long sentAtMs) {
        String cleanFrom = (from == null || from.trim().isEmpty()) ? "unknown" : from.trim();
        String cleanTo = (to == null || to.trim().isEmpty()) ? "ALL" : to.trim();
        if (body == null || body.isEmpty()) return;

        GroupRoom targetGroup = UserAccount.resolveGroup(cleanTo);
        if ((targetGroup != null || cleanTo.startsWith("GRP:"))
                && (targetGroup == null || !targetGroup.members.contains(cleanFrom))) {
            System.out.println("[GROUP-REJECTED] " + cleanFrom + " -> " + cleanTo);
            return;
        }

        knownUsers.add(cleanFrom);
        long now = System.currentTimeMillis();
        long seq = server.seqCounter.incrementAndGet();
        ChatMessage msg = new ChatMessage(seq, cleanFrom, cleanTo, body, ClientHandler.normalizeProtocol(protocol), sentAtMs);
        server.totalMessages.incrementAndGet();
        if (sentAtMs > 0 && now >= sentAtMs) {
            server.totalLatencyMs.addAndGet(Math.min(now - sentAtMs, 60_000L));
            server.latencySamples.incrementAndGet();
        }

        if ("ALL".equalsIgnoreCase(cleanTo)) {
            groupMessages.add(msg);
            System.out.println("[ALL #" + seq + "][" + protocol + "] " + cleanFrom + " -> ALL: " + body);
            Set<String> targets = new LinkedHashSet<>();
            targets.addAll(sessions.keySet());
            targets.addAll(offlineQueues.keySet());
            targets.remove(cleanFrom);
            for (String target : targets) deliverOrQueue(target, msg);
        } else if (targetGroup != null) {
            targetGroup.messages.add(msg);
            System.out.println("[GROUP " + targetGroup.groupId + " #" + seq + "][" + protocol + "] " + cleanFrom + ": " + body);
            for (String member : targetGroup.members) {
                if (!member.equals(cleanFrom)) deliverOrQueue(member, msg);
            }
        } else {
            knownUsers.add(cleanTo);
            appendUserLog(cleanFrom, cleanTo, msg);
            if (!cleanFrom.equals(cleanTo)) appendUserLog(cleanTo, cleanFrom, msg);
            System.out.println("[PRIVATE #" + seq + "][" + protocol + "] " + cleanFrom + " -> " + cleanTo + ": " + body);
            if (!cleanFrom.equals(cleanTo)) deliverOrQueue(cleanTo, msg);
        }
        UserAccount.saveStateFile();
    }

    static void appendUserLog(String ownerUser, String peerUser, ChatMessage msg) {
        String key = ownerUser + "::" + peerUser;
        server.userLogs.computeIfAbsent(key, k -> Collections.synchronizedList(new ArrayList<>())).add(msg);
    }

    static void deliverOrQueue(String targetUser, ChatMessage msg) {
        ConcurrentLinkedQueue<ChatMessage> queue =
                offlineQueues.computeIfAbsent(targetUser, k -> new ConcurrentLinkedQueue<>());
        boolean exists = queue.stream().anyMatch(m -> m.seq == msg.seq);
        if (!exists) queue.offer(msg);

        ClientSession targetSession = sessions.get(targetUser);
        if (targetSession != null && targetSession.online) flushOfflineQueue(targetSession);
        UserAccount.saveStateFile();
    }

    static void registerSession(ClientSession newSession) {
        ClientSession previous = sessions.put(newSession.userId, newSession);
        if (previous != null && previous != newSession && !previous.connId.equals(newSession.connId)) {
            previous.closeQuietly();
        }
        offlineQueues.putIfAbsent(newSession.userId, new ConcurrentLinkedQueue<>());
    }

    static void flushOfflineQueue(ClientSession targetSession) {
        if (targetSession == null || !targetSession.authenticated || !targetSession.online) return;
        ConcurrentLinkedQueue<ChatMessage> queue = offlineQueues.get(targetSession.userId);
        if (queue == null) return;

        synchronized (targetSession) {
            List<ChatMessage> batch = new ArrayList<>(queue);
            batch.sort(Comparator.comparingLong(m -> m.seq));
            for (ChatMessage pending : batch) {
                if (pending.seq <= targetSession.lastAckSeq.get()) continue;
                if (!targetSession.sentSeqs.add(pending.seq)) continue;
                if (!targetSession.sendFrame(pending.formatForProtocol(targetSession.protocol))) {
                    targetSession.sentSeqs.remove(pending.seq);
                    break;
                }
                targetSession.highestSentSeq.accumulateAndGet(pending.seq, Math::max);
            }
        }
    }

    static void ackMessagesUpTo(String userId, long seq) {
        if (userId == null || seq <= 0) return;
        ClientSession session = sessions.get(userId);
        if (session == null || !session.authenticated) return;
        ConcurrentLinkedQueue<ChatMessage> queue = offlineQueues.get(userId);

        synchronized (session) {
            long safeSeq = Math.min(seq, session.highestSentSeq.get());
            if (queue != null) {
                for (ChatMessage pending : queue) {
                    if (pending.seq <= safeSeq && !session.sentSeqs.contains(pending.seq)) {
                        safeSeq = Math.min(safeSeq, pending.seq - 1);
                    }
                }
            }
            if (safeSeq <= session.lastAckSeq.get()) return;
            final long acknowledgedThrough = safeSeq;
            session.lastAckSeq.accumulateAndGet(acknowledgedThrough, Math::max);
            session.sentSeqs.removeIf(n -> n <= acknowledgedThrough);
            if (queue != null) queue.removeIf(m -> m.seq <= acknowledgedThrough);
        }
        UserAccount.saveStateFile();
    }
}
