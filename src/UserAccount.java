package networks;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.*;
import java.util.concurrent.*;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
public class UserAccount {
        final String username;
        final String saltHex;
        final String hashHex;

        UserAccount(String username, String saltHex, String hashHex) {
            this.username = username;
            this.saltHex = saltHex;
            this.hashHex = hashHex;
        }
    
static String registerUser(String username, String password) {
        String u = username == null ? "" : username.trim();
        if (u.isEmpty() || password == null || password.isEmpty()) {
            return "ERR: Username and password are required.";
        }
        if (password.length() > 256) return "ERR: Password is too long.";
        if (!u.matches("[A-Za-z0-9_.-]{3,32}")) {
            return "ERR: Username must be 3-32 characters (letters, numbers, dot, underscore or hyphen).";
        }
        byte[] salt = new byte[16];
        server.RNG.nextBytes(salt);
        String saltHex = ClientHandler.toHex(salt);
        String hashHex = hashPassword(password, salt);
        UserAccount created = new UserAccount(u, saltHex, hashHex);
        if (server.registeredUsers.putIfAbsent(u, created) != null) {
            return "ERR: Username '" + u + "' already exists.";
        }
        server.knownUsers.add(u);
        saveUsersFile();
        saveStateFile();
        return "OK: Registered '" + u + "'.";
    }

    static String verifyLogin(String username, String password) {
        String u = username == null ? "" : username.trim();
        UserAccount acc = server.registeredUsers.get(u);
        if (acc == null) {
            return "ERR: User '" + u + "' not found.";
        }
        if (password == null || password.isEmpty() || password.length() > 256) {
            return "ERR: Invalid password.";
        }
        byte[] salt = ClientHandler.fromHex(acc.saltHex);
        String candidateHash = hashPassword(password, salt);
        if (!ClientHandler.constantTimeEquals(acc.hashHex, candidateHash)) {
            return "ERR: Wrong password.";
        }
        server.knownUsers.add(u);
        return "OK: Logged in as '" + u + "'.";
    }

    static String deleteUser(String username, String password) {
        String u = username == null ? "" : username.trim();
        if (u.isEmpty() || "server".equalsIgnoreCase(u)) {
            return "ERR: Invalid username.";
        }
        UserAccount acc = server.registeredUsers.get(u);
        if (acc == null) {
            return "ERR: Registered user not found.";
        }
        if (password == null || password.isEmpty()) {
            return "ERR: Password required to delete registered account.";
        }
        byte[] salt = ClientHandler.fromHex(acc.saltHex);
        String candidateHash = hashPassword(password, salt);
        if (!ClientHandler.constantTimeEquals(acc.hashHex, candidateHash)) {
            return "ERR: Wrong password; user not deleted.";
        }
        if (!server.registeredUsers.remove(u, acc)) {
            return "ERR: Account changed during deletion; please retry.";
        }
        server.knownUsers.remove(u);
        server.activeWebClients.values().removeIf(w -> u.equals(w.userId));
        server.offlineQueues.remove(u);
        ClientSession s = server.sessions.remove(u);
        if (s != null) {
            s.authenticated = false;
            s.sentSeqs.clear();
            s.lastAckSeq.set(0);
            s.highestSentSeq.set(0);
            s.userId = ClientHandler.deriveStableDeviceId(s.socket);
        }
        for (GroupRoom g : server.groups.values()) {
            if (g.creator.equals(u)) {
                for (String member : g.members) {
                    if (!member.equals(u)) {
                        notifyUserControl(member, "GROUP_DELETED|" + g.groupId + "|" + ClientHandler.escapeField(g.name));
                    }
                }
                server.groups.remove(g.groupId, g);
            } else if (g.members.remove(u)) {
                notifyUserControl(u, "GROUP_REMOVED|" + g.groupId + "|" + ClientHandler.escapeField(g.name));
            }
        }
        server.userLogs.keySet().removeIf(k -> k.startsWith(u + "::") || k.endsWith("::" + u));
        server.webSessions.entrySet().removeIf(e -> e.getValue().equals(u));
        server.webSessionLastSeen.keySet().removeIf(key -> !server.webSessions.containsKey(key));
        saveUsersFile();
        saveStateFile();
        return "OK: Deleted user '" + u + "'.";
    }

    private static String hashPassword(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65_536, 256);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] hash = skf.generateSecret(spec).getEncoded();
            spec.clearPassword();
            String encoded = ClientHandler.toHex(hash);
            Arrays.fill(hash, (byte) 0);
            return encoded;
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException("Password hashing failed", e);
        }
    }




    static GroupRoom resolveGroup(String idOrPrefixed) {
        if (idOrPrefixed == null) return null;
        String raw = idOrPrefixed.trim();
        if (raw.isEmpty()) return null;
        GroupRoom direct = server.groups.get(raw);
        if (direct != null) return direct;
        if (raw.startsWith("GRP:")) {
            return server.groups.get(raw.substring(4).trim());
        }
        return null;
    }

    static String createGroup(String creator, String groupName, Collection<String> members) {
        String c = creator == null ? "" : creator.trim();
        if (c.isEmpty()) {
            return "ERR: Creator required.";
        }
        String name = (groupName == null || groupName.trim().isEmpty())
                ? "Group_" + (server.gidCounter.get() + 1)
                : groupName.trim();
        String gid = "g_" + server.gidCounter.incrementAndGet();
        GroupRoom room = new GroupRoom(gid, name, c, members);
        server.groups.put(gid, room);
        server.knownUsers.add(c);
        for (String m : room.members) {
            server.knownUsers.add(m);
            notifyUserControl(m, "GROUP_CREATED|" + gid + "|" + ClientHandler.escapeField(name) + "|" + ClientHandler.escapeField(c));
        }
        saveStateFile();
        return "OK:" + gid;
    }

    static String addGroupMember(String actor, String groupId, String targetUser) {
        String cleanActor = actor == null ? "" : actor.trim();
        GroupRoom room = resolveGroup(groupId);
        if (room == null) {
            return "ERR: Group '" + groupId + "' not found.";
        }
        if (!room.creator.equals(cleanActor)) {
            return "ERR: Only the group creator (" + room.creator + ") can add members.";
        }
        String target = targetUser == null ? "" : targetUser.trim();
        if (target.isEmpty()) {
            return "ERR: Target username required.";
        }
        room.members.add(target);
        server.knownUsers.add(target);
        notifyUserControl(target, "GROUP_ADDED|" + room.groupId + "|" + ClientHandler.escapeField(room.name) + "|" + ClientHandler.escapeField(room.creator));
        saveStateFile();
        return "OK: Added '" + target + "' to " + room.groupId;
    }

    static String removeGroupMember(String actor, String groupId, String targetUser) {
        String cleanActor = actor == null ? "" : actor.trim();
        GroupRoom room = resolveGroup(groupId);
        if (room == null) {
            return "ERR: Group '" + groupId + "' not found.";
        }
        if (!room.creator.equals(cleanActor)) {
            return "ERR: Only the group creator (" + room.creator + ") can remove members.";
        }
        String target = targetUser == null ? "" : targetUser.trim();
        if (target.isEmpty()) {
            return "ERR: Target username required.";
        }
        if (target.equals(room.creator)) {
            return "ERR: Cannot remove the group creator.";
        }
        boolean removed = room.members.remove(target);
        if (!removed) {
            return "ERR: '" + target + "' is not a member of " + room.groupId;
        }
        notifyUserControl(target, "GROUP_REMOVED|" + room.groupId + "|" + ClientHandler.escapeField(room.name));
        saveStateFile();
        return "OK: Removed '" + target + "' from " + room.groupId;
    }

    static String deleteGroup(String actor, String groupId) {
        String cleanActor = actor == null ? "" : actor.trim();
        GroupRoom room = resolveGroup(groupId);
        if (room == null) {
            return "ERR: Group '" + groupId + "' not found.";
        }
        if (!room.creator.equals(cleanActor)) {
            return "ERR: Only the group creator (" + room.creator + ") can delete the group.";
        }
        server.groups.remove(room.groupId);
        for (String member : room.members) {
            notifyUserControl(member, "GROUP_DELETED|" + room.groupId + "|" + ClientHandler.escapeField(room.name));
        }
        saveStateFile();
        return "OK: Deleted group " + room.groupId;
    }

    private static void notifyUserControl(String userId, String lineMsg) {
        ClientSession session = server.sessions.get(userId);
        if (session == null || !session.online) return;
        if (!"JSON_V1".equalsIgnoreCase(session.protocol)) {
            session.sendFrame(lineMsg);
            return;
        }

        String[] parts = lineMsg.split("\\|", -1);
        String type = parts.length > 0 ? parts[0] : "GROUP_EVENT";
        StringBuilder json = new StringBuilder("{\"type\":\"").append(ClientHandler.escapeJson(type)).append("\"");
        if (parts.length > 1) json.append(",\"groupId\":\"").append(ClientHandler.escapeJson(parts[1])).append("\"");
        if (parts.length > 2) json.append(",\"name\":\"").append(unescapeJsonField(parts[2])).append("\"");
        if (parts.length > 3) json.append(",\"creator\":\"").append(unescapeJsonField(parts[3])).append("\"");
        json.append('}');
        session.sendFrame(json.toString());
    }

    private static String unescapeJsonField(String value) {
        return ClientHandler.escapeJson(ClientHandler.unescapeField(value));
    }

    static List<GroupRoom> getGroupsForUser(String userId) {
        List<GroupRoom> list = new ArrayList<>();
        for (GroupRoom g : server.groups.values()) {
            if (g.members.contains(userId)) {
                list.add(g);
            }
        }
        list.sort(Comparator.comparing(g -> g.groupId));
        return list;
    }


    private static synchronized void saveUsersFile() {
        try {
            Files.createDirectories(server.DATA_DIR);
            List<String> lines = new ArrayList<>();
            for (UserAccount acc : server.registeredUsers.values()) {
                lines.add(acc.username + ":" + acc.saltHex + ":" + acc.hashHex);
            }
            Path tempFile = server.USERS_FILE.resolveSibling(server.USERS_FILE.getFileName().toString() + ".tmp");
            Files.write(tempFile, lines, StandardCharsets.UTF_8);
            try {
                Files.move(tempFile, server.USERS_FILE, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tempFile, server.USERS_FILE, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            System.err.println("[WARN] Failed saving users: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    static synchronized void saveStateFile() {
        try {
            Files.createDirectories(server.DATA_DIR);
            Path tempFile = server.STATE_FILE.resolveSibling(server.STATE_FILE.getFileName().toString() + ".tmp");
            try (ObjectOutputStream oos = new ObjectOutputStream(Files.newOutputStream(tempFile))) {
                oos.writeLong(server.seqCounter.get());
                oos.writeLong(server.gidCounter.get());
                oos.writeObject(new ArrayList<>(server.knownUsers));
                List<ChatMessage> allMessagesCopy;
                synchronized (server.groupMessages) { allMessagesCopy = new ArrayList<>(server.groupMessages); }
                oos.writeObject(allMessagesCopy);
                oos.writeObject(new HashMap<>(server.groups));
                Map<String, List<ChatMessage>> logsCopy = new HashMap<>();
                for (Map.Entry<String, List<ChatMessage>> e : server.userLogs.entrySet()) {
                    synchronized (e.getValue()) {
                        logsCopy.put(e.getKey(), new ArrayList<>(e.getValue()));
                    }
                }
                oos.writeObject(logsCopy);
                Map<String, List<ChatMessage>> pendingCopy = new HashMap<>();
                for (Map.Entry<String, ConcurrentLinkedQueue<ChatMessage>> e : server.offlineQueues.entrySet()) {
                    pendingCopy.put(e.getKey(), new ArrayList<>(e.getValue()));
                }
                oos.writeObject(pendingCopy);
            }
            try {
                Files.move(tempFile, server.STATE_FILE, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tempFile, server.STATE_FILE, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            System.err.println("[WARN] Failed saving state: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    static void loadPersistedData() {
        try {
            if (Files.exists(server.USERS_FILE)) {
                for (String line : Files.readAllLines(server.USERS_FILE, StandardCharsets.UTF_8)) {
                    String[] p = line.split(":", 3);
                    if (p.length == 3 && !p[0].trim().isEmpty()) {
                        String u = p[0].trim();
                        server.registeredUsers.put(u, new UserAccount(u, p[1].trim(), p[2].trim()));
                        server.knownUsers.add(u);
                    }
                }
            }
            if (Files.exists(server.STATE_FILE)) {
                try (ObjectInputStream ois = new ObjectInputStream(Files.newInputStream(server.STATE_FILE))) {
                    server.seqCounter.set(ois.readLong());
                    server.gidCounter.set(ois.readLong());
                    List<String> savedKnown = (List<String>) ois.readObject();
                    List<ChatMessage> savedAllMsgs = (List<ChatMessage>) ois.readObject();
                    Map<String, GroupRoom> savedGroups = (Map<String, GroupRoom>) ois.readObject();
                    Map<String, List<ChatMessage>> savedLogs = (Map<String, List<ChatMessage>>) ois.readObject();

                    if (savedKnown != null) server.knownUsers.addAll(savedKnown);
                    if (savedAllMsgs != null) server.groupMessages.addAll(savedAllMsgs);
                    if (savedGroups != null) server.groups.putAll(savedGroups);
                    if (savedLogs != null) {
                        for (Map.Entry<String, List<ChatMessage>> e : savedLogs.entrySet()) {
                            server.userLogs.put(e.getKey(), Collections.synchronizedList(new ArrayList<>(e.getValue())));
                        }
                    }
                    try {
                        Map<String, List<ChatMessage>> savedPending = (Map<String, List<ChatMessage>>) ois.readObject();
                        if (savedPending != null) {
                            for (Map.Entry<String, List<ChatMessage>> e : savedPending.entrySet()) {
                                server.offlineQueues.put(e.getKey(), new ConcurrentLinkedQueue<>(e.getValue()));
                            }
                        }
                    } catch (EOFException oldStateFormat) {
                        // Existing state.ser files did not include pending delivery queues.
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("[WARN] Failed loading persisted data: " + e.getMessage());
        }
    }
}
