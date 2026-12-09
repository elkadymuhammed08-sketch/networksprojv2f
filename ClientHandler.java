package networks;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
class ClientHandler extends Thread {
        private final Socket socket;
        private ClientSession session;

        ClientHandler(Socket socket) {
            super("ClientHandler-" + socket.getRemoteSocketAddress());
            this.socket = socket;
        }

        @Override
        public void run() {
            final String connId = "sock_" + server.connCounter.incrementAndGet();
            String initialUserId = deriveStableDeviceId(socket);
            try {
                BufferedReader in = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                OutputStream rawOut = socket.getOutputStream();
                PrintWriter out = new PrintWriter(
                        new OutputStreamWriter(rawOut, StandardCharsets.UTF_8), false);

                String firstLine = in.readLine();
                if (firstLine == null) return;

                if (isHttpRequestLine(firstLine)) {
                    WebClientInfo.handleHttp(firstLine, in, rawOut, socket);
                    return;
                }

                String protocol = "LINE_V1";
                String requestedUser = initialUserId;
                boolean hello = false;
                if (firstLine.startsWith("HELLO|")) {
                    String[] helloParts = firstLine.split("\\|", -1);
                    hello = true;
                    if (helloParts.length >= 2 && !helloParts[1].trim().isEmpty()) {
                        requestedUser = unescapeField(helloParts[1].trim());
                    }
                    if (helloParts.length >= 3) protocol = normalizeProtocol(helloParts[2].trim());
                } else if (firstLine.trim().startsWith("{")
                        && "HELLO".equalsIgnoreCase(extractJsonString(firstLine, "type"))) {
                    protocol = "JSON_V1";
                    hello = true;
                    String requested = extractJsonString(firstLine, "userId");
                    if (requested != null && !requested.trim().isEmpty()) requestedUser = requested.trim();
                }

                session = new ClientSession(connId, requestedUser, protocol, socket, out);
                session.lastActivityMs = System.currentTimeMillis();
                server.socketConnections.put(connId, session);

                session.sendFrame("JSON_V1".equals(protocol)
                        ? "{\"type\":\"CONNECTED\",\"userId\":\"" + escapeJson(requestedUser) + "\",\"protocol\":\"" + protocol + "\",\"authRequired\":true}"
                        : "CONNECTED|" + escapeField(requestedUser) + "|" + protocol);

                if (!hello) processIncomingSocketLine(firstLine, session);

                String line;
                while ((line = in.readLine()) != null && session.online) {
                    processIncomingSocketLine(line, session);
                }
            } catch (IOException e) {
                // Normal client disconnect.
            } finally {
                if (session != null) {
                    session.online = false;
                    server.socketConnections.remove(session.connId, session);
                    if (session.authenticated) {
                        server.sessions.remove(session.userId, session);
                    }
                    session.closeQuietly();
                } else {
                    try { socket.close(); } catch (IOException ignored) { }
                }
            }
        }
    
private static void processIncomingSocketLine(String rawLine, ClientSession sender) {
        if (rawLine == null || rawLine.isEmpty() || sender == null) return;
        long now = System.currentTimeMillis();
        sender.lastActivityMs = now;
        server.totalBytes.addAndGet(rawLine.getBytes(StandardCharsets.UTF_8).length);
        String trimmed = rawLine.trim();

        // JSON_V1 control and message frames
        if (trimmed.startsWith("{")) {
            String type = extractJsonString(trimmed, "type");
            if ("PING".equalsIgnoreCase(type)) {
                sender.sendFrame("{\"type\":\"PONG\",\"ts\":" + now + "}"); return;
            }
            if ("PONG".equalsIgnoreCase(type)) return;
            if ("METRICS".equalsIgnoreCase(type)) {
                sender.sendFrame(WebClientInfo.buildMetricsJson()); return;
            }
            if ("REGISTER".equalsIgnoreCase(type)) {
                String u = extractJsonString(trimmed, "username");
                String p = extractJsonString(trimmed, "password");
                String result = UserAccount.registerUser(u, p);
                if (result.startsWith("OK:")) server.authenticateSocketSession(sender, u);
                sender.sendFrame("{\"type\":\"AUTH_RES\",\"msg\":\"" + escapeJson(result) + "\"}");
                if (result.startsWith("OK:")) server.flushOfflineQueue(sender);
                return;
            }
            if ("LOGIN".equalsIgnoreCase(type)) {
                String u = extractJsonString(trimmed, "username");
                String p = extractJsonString(trimmed, "password");
                String result = UserAccount.verifyLogin(u, p);
                if (result.startsWith("OK:")) server.authenticateSocketSession(sender, u);
                sender.sendFrame("{\"type\":\"AUTH_RES\",\"msg\":\"" + escapeJson(result) + "\"}");
                if (result.startsWith("OK:")) server.flushOfflineQueue(sender);
                return;
            }
            if ("ACK".equalsIgnoreCase(type)) {
                if (sender.authenticated) server.ackMessagesUpTo(sender.userId, extractJsonLong(trimmed, "seq", 0L));
                return;
            }
            if (!sender.authenticated) {
                sender.sendFrame("{\"type\":\"ERROR\",\"msg\":\"Please login first.\"}"); return;
            }
            if ("DELETE_USER".equalsIgnoreCase(type)) {
                String u = extractJsonString(trimmed, "username");
                String p = extractJsonString(trimmed, "password");
                String result = sender.userId.equals(u) ? UserAccount.deleteUser(u, p) : "ERR: You can only delete your own account.";
                sender.sendFrame("{\"type\":\"AUTH_RES\",\"msg\":\"" + escapeJson(result) + "\"}");
                if (result.startsWith("OK:")) sender.closeQuietly();
                return;
            }
            if ("CREATE_GROUP".equalsIgnoreCase(type)) {
                String gName = extractJsonString(trimmed, "name");
                String membersCsv = extractJsonString(trimmed, "members");
                List<String> members = membersCsv == null ? Collections.emptyList() : Arrays.asList(membersCsv.split(","));
                sender.sendFrame("{\"type\":\"GROUP_RES\",\"msg\":\"" + escapeJson(UserAccount.createGroup(sender.userId, gName, members)) + "\"}"); return;
            }
            if ("ADD_MEMBER".equalsIgnoreCase(type)) {
                sender.sendFrame("{\"type\":\"GROUP_RES\",\"msg\":\"" + escapeJson(UserAccount.addGroupMember(sender.userId, extractJsonString(trimmed, "groupId"), extractJsonString(trimmed, "user"))) + "\"}"); return;
            }
            if ("REMOVE_MEMBER".equalsIgnoreCase(type)) {
                sender.sendFrame("{\"type\":\"GROUP_RES\",\"msg\":\"" + escapeJson(UserAccount.removeGroupMember(sender.userId, extractJsonString(trimmed, "groupId"), extractJsonString(trimmed, "user"))) + "\"}"); return;
            }
            if ("DELETE_GROUP".equalsIgnoreCase(type)) {
                sender.sendFrame("{\"type\":\"GROUP_RES\",\"msg\":\"" + escapeJson(UserAccount.deleteGroup(sender.userId, extractJsonString(trimmed, "groupId"))) + "\"}"); return;
            }
            if (type == null || "MSG".equalsIgnoreCase(type)) {
                String body = extractJsonString(trimmed, "body");
                if (body != null && !body.isEmpty()) {
                    String to = extractJsonString(trimmed, "to");
                    server.routeMessage(sender.userId, (to == null || to.isEmpty()) ? "ALL" : to.trim(), body, "JSON_V1", extractJsonLong(trimmed, "sentAtMs", now));
                }
            }
            return;
        }

        // LINE_V1 control and message frames
        if (trimmed.startsWith("PING")) { sender.sendFrame("PONG|" + now); return; }
        if (trimmed.startsWith("PONG")) return;
        if ("METRICS".equals(trimmed)) { sender.sendFrame("METRICS|" + escapeField(WebClientInfo.buildMetricsJson())); return; }
        if (trimmed.startsWith("REGISTER|")) {
            String[] p = rawLine.split("\\|", 3);
            String u = p.length > 1 ? unescapeField(p[1]) : "";
            String result = UserAccount.registerUser(u, p.length > 2 ? unescapeField(p[2]) : "");
            if (result.startsWith("OK:")) server.authenticateSocketSession(sender, u);
            sender.sendFrame("AUTH|" + escapeField(result));
            if (result.startsWith("OK:")) server.flushOfflineQueue(sender);
            return;
        }
        if (trimmed.startsWith("LOGIN|")) {
            String[] p = rawLine.split("\\|", 3);
            String u = p.length > 1 ? unescapeField(p[1]) : "";
            String result = UserAccount.verifyLogin(u, p.length > 2 ? unescapeField(p[2]) : "");
            if (result.startsWith("OK:")) server.authenticateSocketSession(sender, u);
            sender.sendFrame("AUTH|" + escapeField(result));
            if (result.startsWith("OK:")) server.flushOfflineQueue(sender);
            return;
        }
        if (!sender.authenticated) {
            sender.sendFrame("AUTH|ERR: Please register or login first."); return;
        }
        if (trimmed.startsWith("ACK|")) {
            String[] p = rawLine.split("\\|", -1);
            if (p.length >= 2) server.ackMessagesUpTo(sender.userId, parseLongOrDefault(p[1], 0L));
            return;
        }
        if (trimmed.startsWith("DELETE_USER|")) {
            String[] p = rawLine.split("\\|", 3);
            String u = p.length > 1 ? unescapeField(p[1]) : "";
            String result = sender.userId.equals(u)
                    ? UserAccount.deleteUser(u, p.length > 2 ? unescapeField(p[2]) : "")
                    : "ERR: You can only delete your own account.";
            sender.sendFrame("AUTH|" + escapeField(result));
            if (result.startsWith("OK:")) sender.closeQuietly();
            return;
        }
        if (trimmed.startsWith("CREATE_GROUP|")) {
            String[] p = rawLine.split("\\|", 3);
            String name = p.length > 1 ? unescapeField(p[1]) : "Group";
            List<String> members = p.length > 2 && !p[2].isEmpty()
                    ? Arrays.asList(unescapeField(p[2]).split(",")) : Collections.emptyList();
            sender.sendFrame("GROUP|" + escapeField(UserAccount.createGroup(sender.userId, name, members))); return;
        }
        if (trimmed.startsWith("ADD_MEMBER|")) {
            String[] p = rawLine.split("\\|", 3);
            sender.sendFrame("GROUP|" + escapeField(UserAccount.addGroupMember(sender.userId, p.length > 1 ? unescapeField(p[1]) : "", p.length > 2 ? unescapeField(p[2]) : ""))); return;
        }
        if (trimmed.startsWith("REMOVE_MEMBER|")) {
            String[] p = rawLine.split("\\|", 3);
            sender.sendFrame("GROUP|" + escapeField(UserAccount.removeGroupMember(sender.userId, p.length > 1 ? unescapeField(p[1]) : "", p.length > 2 ? unescapeField(p[2]) : ""))); return;
        }
        if (trimmed.startsWith("DELETE_GROUP|")) {
            String[] p = rawLine.split("\\|", 2);
            sender.sendFrame("GROUP|" + escapeField(UserAccount.deleteGroup(sender.userId, p.length > 1 ? unescapeField(p[1]) : ""))); return;
        }
        if (trimmed.startsWith("MSG|")) {
            String[] p = rawLine.split("\\|", 4);
            if (p.length >= 3) {
                String to = unescapeField(p[1]).trim();
                long sentAt = p.length == 4 ? parseLongOrDefault(p[2], now) : now;
                String body = unescapeField(p.length == 4 ? p[3] : p[2]);
                if (!body.isEmpty()) server.routeMessage(sender.userId, to.isEmpty() ? "ALL" : to, body, "LINE_V1", sentAt);
            }
            return;
        }
        server.routeMessage(sender.userId, "ALL", rawLine, sender.protocol, now);
    }
static boolean isHttpRequestLine(String line) {
        return line.startsWith("GET ") || line.startsWith("POST ") || line.startsWith("HEAD ") || line.startsWith("OPTIONS ");
    }

    static String normalizeProtocol(String p) {
        return "JSON_V1".equalsIgnoreCase(p) ? "JSON_V1" : "LINE_V1";
    }

    static String deriveStableDeviceId(Socket s) {
        InetAddress addr = s.getInetAddress();
        if (addr == null) return "unknown";
        String ip = addr.getHostAddress();
        return ip.contains(".") ? "u_" + ip.substring(ip.lastIndexOf('.') + 1) : ip;
    }

    static Map<String, String> parseQueryParams(String query) {
        Map<String, String> map = new LinkedHashMap<>();
        if (query == null || query.isEmpty()) return map;
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq >= 0) {
                String k = urlDecode(pair.substring(0, eq));
                String v = urlDecode(pair.substring(eq + 1));
                if (!k.isEmpty()) map.put(k, v);
            }
        }
        return map;
    }

    static String urlEncode(String s) {
        try {
            return URLEncoder.encode(s, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException e) {
            return s;
        }
    }

    private static String urlDecode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException | IllegalArgumentException e) {
            return s;
        }
    }

    
    static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    static byte[] fromHex(String hex) {
        if (hex == null || (hex.length() % 2) != 0) return new byte[0];
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(hex.charAt(i), 16);
            int lo = Character.digit(hex.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) return new byte[0];
            out[i / 2] = (byte) ((hi << 4) + lo);
        }
        return out;
    }

    static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null || a.length() != b.length()) return false;
        int diff = 0;
        for (int i = 0; i < a.length(); i++) {
            diff |= a.charAt(i) ^ b.charAt(i);
        }
        return diff == 0;
    }

    static String escapeField(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '|':  sb.append("\\p"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:   sb.append(c); break;
            }
        }
        return sb.toString();
    }

    static String unescapeField(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                switch (next) {
                    case '\\': sb.append('\\'); break;
                    case 'p':  sb.append('|'); break;
                    case 'n':  sb.append('\n'); break;
                    case 'r':  sb.append('\r'); break;
                    case 't':  sb.append('\t'); break;
                    default:   sb.append('\\').append(next); break;
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    else sb.append(c);
                    break;
            }
        }
        return sb.toString();
    }

    static String extractJsonString(String json, String key) {
        String raw = extractJsonRawValue(json, key);
        if (raw == null || raw.isEmpty() || raw.charAt(0) != '"') return null;
        int[] index = {0};
        return parseJsonStringToken(raw, index);
    }

    static long extractJsonLong(String json, String key, long fallback) {
        String raw = extractJsonRawValue(json, key);
        if (raw == null) return fallback;
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String extractJsonRawValue(String json, String wantedKey) {
        if (json == null || wantedKey == null) return null;
        int i = skipJsonWhitespace(json, 0);
        if (i >= json.length() || json.charAt(i) != '{') return null;
        i++;
        while (i < json.length()) {
            i = skipJsonWhitespace(json, i);
            if (i >= json.length() || json.charAt(i) == '}') return null;
            int[] index = {i};
            String key = parseJsonStringToken(json, index);
            if (key == null) return null;
            i = skipJsonWhitespace(json, index[0]);
            if (i >= json.length() || json.charAt(i) != ':') return null;
            i = skipJsonWhitespace(json, i + 1);
            int valueStart = i;
            int valueEnd = skipJsonValue(json, i);
            if (valueEnd <= valueStart) return null;
            if (wantedKey.equals(key)) return json.substring(valueStart, valueEnd);
            i = skipJsonWhitespace(json, valueEnd);
            if (i < json.length() && json.charAt(i) == ',') i++;
            else return null;
        }
        return null;
    }

    private static int skipJsonWhitespace(String json, int index) {
        while (index < json.length() && Character.isWhitespace(json.charAt(index))) index++;
        return index;
    }

    private static int skipJsonValue(String json, int start) {
        if (start >= json.length()) return start;
        char first = json.charAt(start);
        if (first == '"') {
            int[] index = {start};
            if (parseJsonStringToken(json, index) == null) return start;
            return index[0];
        }
        if (first == '{' || first == '[') {
            int depth = 0;
            boolean inString = false;
            boolean escaped = false;
            for (int i = start; i < json.length(); i++) {
                char c = json.charAt(i);
                if (inString) {
                    if (escaped) escaped = false;
                    else if (c == '\\') escaped = true;
                    else if (c == '"') inString = false;
                } else {
                    if (c == '"') inString = true;
                    else if (c == '{' || c == '[') depth++;
                    else if (c == '}' || c == ']') {
                        depth--;
                        if (depth == 0) return i + 1;
                    }
                }
            }
            return start;
        }
        int i = start;
        while (i < json.length() && json.charAt(i) != ',' && json.charAt(i) != '}'
                && json.charAt(i) != ']' && !Character.isWhitespace(json.charAt(i))) i++;
        return i;
    }

    private static String parseJsonStringToken(String json, int[] index) {
        int i = skipJsonWhitespace(json, index[0]);
        if (i >= json.length() || json.charAt(i) != '"') return null;
        StringBuilder value = new StringBuilder();
        for (i++; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c == '"') {
                index[0] = i + 1;
                return value.toString();
            }
            if (c != '\\') {
                value.append(c);
                continue;
            }
            if (++i >= json.length()) return null;
            char escaped = json.charAt(i);
            switch (escaped) {
                case '"': value.append('"'); break;
                case '\\': value.append('\\'); break;
                case '/': value.append('/'); break;
                case 'b': value.append('\b'); break;
                case 'f': value.append('\f'); break;
                case 'n': value.append('\n'); break;
                case 'r': value.append('\r'); break;
                case 't': value.append('\t'); break;
                case 'u':
                    if (i + 4 >= json.length()) return null;
                    try { value.append((char) Integer.parseInt(json.substring(i + 1, i + 5), 16)); }
                    catch (NumberFormatException e) { return null; }
                    i += 4;
                    break;
                default: return null;
            }
        }
        return null;
    }

    static long parseLongOrDefault(String val, long fallback) {
        if (val == null) return fallback;
        try {
            return Long.parseLong(val.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}