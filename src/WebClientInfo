package networks;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
class WebClientInfo {
        final String sid;
        final String ip;
        volatile String userId;
        volatile long lastSeenMs;

        WebClientInfo(String sid, String ip, String userId, long lastSeenMs) {
            this.sid = sid;
            this.ip = ip;
            this.userId = userId;
            this.lastSeenMs = lastSeenMs;
        }
    
static void handleHttp(String requestLine, BufferedReader in, OutputStream rawOut, Socket socket) throws IOException {
        Map<String, String> headers = new LinkedHashMap<>();
        String header;
        while ((header = in.readLine()) != null && !header.isEmpty()) {
            int colon = header.indexOf(':');
            if (colon > 0) headers.put(header.substring(0, colon).trim().toLowerCase(Locale.ROOT), header.substring(colon + 1).trim());
        }

        String[] requestParts = requestLine.split(" ");
        String method = requestParts.length > 0 ? requestParts[0].toUpperCase(Locale.ROOT) : "GET";
        String pathAndQuery = requestParts.length >= 2 ? requestParts[1] : "/";
        String path = pathAndQuery.contains("?") ? pathAndQuery.substring(0, pathAndQuery.indexOf('?')) : pathAndQuery;
        String query = pathAndQuery.contains("?") ? pathAndQuery.substring(pathAndQuery.indexOf('?') + 1) : "";
        Map<String, String> params = ClientHandler.parseQueryParams(query);

        if ("POST".equals(method)) {
            int contentLength = (int) Math.max(0L, Math.min(65_536L,
                    ClientHandler.parseLongOrDefault(headers.get("content-length"), 0L)));
            StringBuilder body = new StringBuilder(contentLength);
            for (int i = 0; i < contentLength; i++) {
                int ch = in.read();
                if (ch < 0) break;
                body.append((char) ch);
            }
            Map<String, String> bodyParams = ClientHandler.parseQueryParams(body.toString());
            params.putAll(bodyParams);
        }

        Map<String, String> cookies = new LinkedHashMap<>();
        String cookieHeader = headers.get("cookie");
        if (cookieHeader != null) {
            for (String part : cookieHeader.split(";")) {
                int eq = part.indexOf('=');
                if (eq > 0) cookies.put(part.substring(0, eq).trim(), part.substring(eq + 1).trim());
            }
        }

        String clientIp = socket.getInetAddress() != null ? socket.getInetAddress().getHostAddress() : "unknown";
        String sid = cookies.get("csen_client_sid");
        if (sid == null || !sid.matches("web_[0-9a-f]{32}")) {
            byte[] idBytes = new byte[16];
            server.RNG.nextBytes(idBytes);
            sid = "web_" + ClientHandler.toHex(idBytes);
        }
        String setClientSidHeader = "Set-Cookie: csen_client_sid=" + sid + "; Path=/; SameSite=Lax\r\n";

        String token = cookies.getOrDefault("csen_sid", "");
        String user = server.webSessions.get(token);
        Long lastSeen = server.webSessionLastSeen.get(token);
        long requestNow = System.currentTimeMillis();
        if (user != null && (lastSeen == null || requestNow - lastSeen > server.WEB_SESSION_IDLE_TIMEOUT_MS)) {
            server.webSessions.remove(token);
            server.webSessionLastSeen.remove(token);
            user = null;
            token = "";
        } else if (user != null) {
            server.webSessionLastSeen.put(token, requestNow);
        }
        boolean authenticated = user != null && server.registeredUsers.containsKey(user);
        if (!authenticated) user = "guest-" + ClientHandler.deriveStableDeviceId(socket);
        String peer = params.getOrDefault("peer", "ALL").trim();
        if (peer.isEmpty()) peer = "ALL";
        String statusBanner = params.getOrDefault("status", "");
        String setCookieHeaders = setClientSidHeader;

        if ("/auth".equals(path)) {
            if (!"POST".equals(method)) {
                sendHttp(rawOut, 405, "Method Not Allowed", "text/plain; charset=UTF-8", "Use POST for authentication.", "Allow: POST\r\n");
                return;
            }
            String action = params.getOrDefault("action", "login");
            String authUser = params.getOrDefault("authUser", "").trim();
            String authPass = params.getOrDefault("authPass", "");
            String result;
            if ("register".equalsIgnoreCase(action)) {
                result = UserAccount.registerUser(authUser, authPass);
            } else if ("delete".equalsIgnoreCase(action)) {
                if (!authenticated || !user.equals(authUser)) result = "ERR: Login as the account you want to delete.";
                else result = UserAccount.deleteUser(user, authPass);
                if (result.startsWith("OK:")) {
                    server.webSessions.remove(token);
                    server.webSessionLastSeen.remove(token);
                    setCookieHeaders = setClientSidHeader + "Set-Cookie: csen_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict\r\n";
                    authenticated = false;
                    user = "guest-" + ClientHandler.deriveStableDeviceId(socket);
                }
            } else {
                result = UserAccount.verifyLogin(authUser, authPass);
            }
            if (("register".equalsIgnoreCase(action) || "login".equalsIgnoreCase(action)) && result.startsWith("OK:")) {
                if (!token.isEmpty()) {
                    server.webSessions.remove(token);
                    server.webSessionLastSeen.remove(token);
                }
                token = createWebSession(authUser);
                user = authUser;
                authenticated = true;
                setCookieHeaders = setClientSidHeader + "Set-Cookie: csen_sid=" + token + "; Path=/; HttpOnly; SameSite=Strict\r\n";
            }
            server.touchWebSession(sid, user, clientIp);
            String location = "/?peer=" + ClientHandler.urlEncode(peer) + "&status=" + ClientHandler.urlEncode(result);
            sendRedirect(rawOut, location, setCookieHeaders);
            return;
        }

        if ("/logout".equals(path)) {
            server.activeWebClients.remove(sid);
            if (!token.isEmpty()) {
                server.webSessions.remove(token);
                server.webSessionLastSeen.remove(token);
            }
            sendRedirect(rawOut, "/?status=" + ClientHandler.urlEncode("Logged out."),
                    setClientSidHeader + "Set-Cookie: csen_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict\r\n");
            return;
        }

        if ("/heartbeat".equals(path)) {
            server.touchWebSession(sid, user, clientIp);
            byte[] bytes = ("OK:" + server.getActiveConnectionsCount()).getBytes(StandardCharsets.UTF_8);
            writeHttpResponse(rawOut, 200, "OK", "text/plain; charset=UTF-8", bytes, setCookieHeaders);
            return;
        }

        if ("/metrics".equals(path)) {
            server.touchWebSession(sid, user, clientIp);
            byte[] bytes = WebClientInfo.buildMetricsJson().getBytes(StandardCharsets.UTF_8);
            writeHttpResponse(rawOut, 200, "OK", "application/json; charset=UTF-8", bytes, setCookieHeaders);
            return;
        }

        if ("/history".equals(path)) {
            if (!authenticated) {
                sendHttp(rawOut, 401, "Unauthorized", "text/plain; charset=UTF-8", "Login required.", "");
                return;
            }
            server.touchWebSession(sid, user, clientIp);
            String selectedPeer = params.getOrDefault("peer", "ALL").trim();
            List<ChatMessage> messages = getVisibleMessages(user, selectedPeer);
            if (messages == null) {
                sendHttp(rawOut, 403, "Forbidden", "text/plain; charset=UTF-8", "You are not a member of that group.", "");
                return;
            }
            String fragment = renderMessages(messages);
            acknowledgeWebMessages(user, messages);
            writeHttpResponse(rawOut, 200, "OK", "text/html; charset=UTF-8", fragment.getBytes(StandardCharsets.UTF_8), setCookieHeaders);
            return;
        }

        if (("/send".equals(path) || "/group".equals(path)) && !"POST".equals(method)) {
            sendHttp(rawOut, 405, "Method Not Allowed", "text/plain; charset=UTF-8", "Use POST for this action.", "Allow: POST\r\n");
            return;
        }
        if ("/send".equals(path) || "/group".equals(path)) {
            if (!authenticated) {
                sendRedirect(rawOut, "/?status=" + ClientHandler.urlEncode("Please login or register first."), "");
                return;
            }
            server.touchWebSession(sid, user, clientIp);
        }

        if ("/group".equals(path)) {
            String op = params.getOrDefault("op", "").trim();
            String gid = params.getOrDefault("gid", peer).trim();
            String gname = params.getOrDefault("gname", "").trim();
            String target = params.getOrDefault("target", "").trim();
            String membersRaw = params.getOrDefault("members", "").trim();
            if ("create".equalsIgnoreCase(op)) {
                List<String> members = new ArrayList<>();
                if (!membersRaw.isEmpty()) for (String item : membersRaw.split(",")) if (!item.trim().isEmpty()) members.add(item.trim());
                String result = UserAccount.createGroup(user, gname, members);
                if (result.startsWith("OK:")) { peer = result.substring(3).trim(); statusBanner = "Created group " + peer; }
                else statusBanner = result;
            } else if ("add".equalsIgnoreCase(op)) {
                statusBanner = UserAccount.addGroupMember(user, gid, target);
            } else if ("remove".equalsIgnoreCase(op)) {
                statusBanner = UserAccount.removeGroupMember(user, gid, target);
            } else if ("delete".equalsIgnoreCase(op)) {
                statusBanner = UserAccount.deleteGroup(user, gid);
                if (statusBanner.startsWith("OK:") && gid.equals(peer)) peer = "ALL";
            }
            sendRedirect(rawOut, "/?peer=" + ClientHandler.urlEncode(peer) + "&status=" + ClientHandler.urlEncode(statusBanner), setCookieHeaders);
            return;
        }

        if ("/send".equals(path)) {
            String message = params.get("msg");
        long sentAt = ClientHandler.parseLongOrDefault(params.get("sentAtMs"), System.currentTimeMillis());
            if (message != null && !message.trim().isEmpty()) server.routeMessage(user, peer, message, "JSON_V1", sentAt);
            sendRedirect(rawOut, "/?peer=" + ClientHandler.urlEncode(peer), setCookieHeaders);
            return;
        }

        server.touchWebSession(sid, user, clientIp);
        List<ChatMessage> visibleMessages = getVisibleMessages(user, peer);
        if (visibleMessages == null) visibleMessages = Collections.emptyList();
        if (authenticated) acknowledgeWebMessages(user, visibleMessages);

        String chatHeading;
        GroupRoom selectedGroup = UserAccount.resolveGroup(peer);
        if ("ALL".equalsIgnoreCase(peer)) {
            chatHeading = "Broadcast Chat (ALL)";
        } else if (selectedGroup != null) {
            peer = selectedGroup.groupId;
            chatHeading = "Group: " + escapeHtml(selectedGroup.name) + " (" + escapeHtml(selectedGroup.groupId)
                    + ") - Creator: " + escapeHtml(selectedGroup.creator);
        } else {
            chatHeading = "Private Chat: " + escapeHtml(user) + " <-> " + escapeHtml(peer);
        }

        StringBuilder userButtonsHtml = new StringBuilder();
        userButtonsHtml.append("<a href='/?peer=ALL' style='display:inline-block;padding:4px 9px;margin:2px;border-radius:12px;font-size:12px;text-decoration:none;")
                .append("ALL".equalsIgnoreCase(peer) ? "background:#075e54;color:#fff;font-weight:bold;" : "background:#e0e0e0;color:#222;")
                .append("'>ALL</a>");
        if (authenticated) {
            for (GroupRoom g : UserAccount.getGroupsForUser(user)) {
                boolean selected = g.groupId.equals(peer);
                userButtonsHtml.append("<a href='/?peer=").append(ClientHandler.urlEncode(g.groupId)).append("' style='display:inline-block;padding:4px 9px;margin:2px;border-radius:12px;font-size:12px;text-decoration:none;")
                        .append(selected ? "background:#005f73;color:#fff;font-weight:bold;" : "background:#d8f3dc;color:#1b4332;")
                        .append("'>").append(escapeHtml(g.name)).append(" (").append(escapeHtml(g.groupId)).append(")</a>");
            }
            for (String known : server.getActiveAndKnownUsers()) {
                if (known.equals(user)) continue;
                boolean selected = known.equals(peer);
                userButtonsHtml.append("<a href='/?peer=").append(ClientHandler.urlEncode(known)).append("' style='display:inline-block;padding:4px 9px;margin:2px;border-radius:12px;font-size:12px;text-decoration:none;")
                        .append(selected ? "background:#128c7e;color:#fff;font-weight:bold;" : "background:#e0e0e0;color:#222;")
                        .append("'>").append(escapeHtml(known)).append("</a>");
            }
        }

        String authHtml;
        if (authenticated) {
            authHtml = "<div style='max-width:500px;margin:0 auto 8px auto;background:#fff;padding:8px 10px;border-radius:8px;font-size:12px;'>"
                    + "Signed in as <b>" + escapeHtml(user) + "</b> &middot; <a href='/logout'>Logout</a>"
                    + "<form method='POST' action='/auth' style='display:flex;gap:4px;flex-wrap:wrap;margin-top:6px;'>"
                    + "<input type='hidden' name='authUser' value='" + escapeHtml(user) + "'/>"
                    + "<input type='password' name='authPass' placeholder='Password to delete account' style='flex:1;min-width:130px;padding:5px;'/>"
                    + "<button type='submit' name='action' value='delete' style='padding:5px 8px;background:#c0392b;color:#fff;border:none;border-radius:5px;'>Delete Account</button></form>"
                    + (statusBanner.isEmpty() ? "" : "<div style='margin-top:4px;color:#075e54;font-weight:bold;'>" + escapeHtml(statusBanner) + "</div>") + "</div>";
        } else {
            authHtml = "<div style='max-width:500px;margin:0 auto 8px auto;background:#fff;padding:8px 10px;border-radius:8px;font-size:12px;'>"
                    + "<form method='POST' action='/auth' style='display:flex;gap:4px;flex-wrap:wrap;'>"
                    + "<input type='text' name='authUser' placeholder='Account Username' style='flex:1;min-width:95px;padding:5px;' required/>"
                    + "<input type='password' name='authPass' placeholder='Password' style='flex:1;min-width:95px;padding:5px;' required/>"
                    + "<button type='submit' name='action' value='login' style='padding:5px 8px;background:#2980b9;color:#fff;border:none;border-radius:5px;'>Login</button>"
                    + "<button type='submit' name='action' value='register' style='padding:5px 8px;background:#27ae60;color:#fff;border:none;border-radius:5px;'>Register</button></form>"
                    + (statusBanner.isEmpty() ? "" : "<div style='margin-top:4px;color:#075e54;font-weight:bold;'>" + escapeHtml(statusBanner) + "</div>") + "</div>";
        }

        StringBuilder groupControlsHtml = new StringBuilder();
        if (authenticated) {
            groupControlsHtml.append("<div style='max-width:500px;margin:8px auto;background:#fff;padding:8px 10px;border-radius:8px;font-size:12px;'>")
                    .append("<form method='POST' action='/group' style='display:flex;gap:4px;flex-wrap:wrap;margin-bottom:6px;'>")
                    .append("<input type='hidden' name='peer' value='").append(escapeHtml(peer)).append("'/><input type='hidden' name='op' value='create'/>")
                    .append("<input type='text' name='gname' placeholder='New Group Name' style='flex:1;min-width:110px;padding:5px;'/>")
                    .append("<input type='text' name='members' placeholder='Members (u1,u2)' style='flex:1;min-width:110px;padding:5px;'/>")
                    .append("<button type='submit' style='padding:5px 8px;background:#075e54;color:#fff;border:none;border-radius:5px;'>Create Group</button></form>");
            if (selectedGroup != null && selectedGroup.creator.equals(user)) {
                List<String> sortedMembers = new ArrayList<>(selectedGroup.members);
                Collections.sort(sortedMembers);
                groupControlsHtml.append("<div style='color:#444;margin-bottom:4px;'><b>Creator Controls</b> (Members: ")
                        .append(escapeHtml(String.join(", ", sortedMembers))).append(")</div>")
                        .append("<form method='POST' action='/group' style='display:flex;gap:4px;flex-wrap:wrap;'>")
                        .append("<input type='hidden' name='peer' value='").append(escapeHtml(peer)).append("'/><input type='hidden' name='gid' value='").append(escapeHtml(selectedGroup.groupId)).append("'/>")
                        .append("<input type='text' name='target' placeholder='Username' style='width:110px;padding:5px;'/>")
                        .append("<button type='submit' name='op' value='add' style='padding:5px 8px;background:#128c7e;color:#fff;border:none;border-radius:5px;'>Add</button>")
                        .append("<button type='submit' name='op' value='remove' style='padding:5px 8px;background:#e67e22;color:#fff;border:none;border-radius:5px;'>Remove</button>")
                        .append("<button type='submit' name='op' value='delete' style='padding:5px 8px;background:#c0392b;color:#fff;border:none;border-radius:5px;'>Delete Group</button></form>");
            }
            groupControlsHtml.append("</div>");
        }

        String historyHtml = renderMessages(visibleMessages);

        int activeCount = server.getActiveConnectionsCount();
        String html = "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width, initial-scale=1.0'>"
                + "<title>CSEN 503 Chat</title><script>let statusPolling=false;async function pollStatus(){if(statusPolling)return;statusPolling=true;try{await fetch('/heartbeat',{credentials:'same-origin',cache:'no-store'});const response=await fetch('/metrics',{credentials:'same-origin',cache:'no-store'});if(!response.ok)throw new Error('HTTP '+response.status);const m=await response.json();const el=document.getElementById('metricsBar');if(el){el.textContent='Active: '+m.activeConnections+' | Msgs: '+m.totalMessages+' | Throughput: '+m.throughputMsgPerSec+' msg/s | Avg Latency: '+m.avgLatencyMs+' ms';}}catch(error){console.error('Metrics polling failed:',error);const el=document.getElementById('metricsBar');if(el){el.textContent='Metrics unavailable: '+error.message;}}finally{statusPolling=false;}}function pollHistory(){var el=document.getElementById('chatHistory');if(!el)return;var p=new URLSearchParams(location.search).get('peer')||'ALL';fetch('/history?peer='+encodeURIComponent(p),{credentials:'same-origin'}).then(function(r){if(!r.ok)throw new Error('history unavailable');return r.text();}).then(function(h){el.innerHTML=h;el.scrollTop=el.scrollHeight;}).catch(function(error){console.error('History polling failed:',error);});}pollStatus();pollHistory();setInterval(pollStatus,3000);setInterval(pollHistory,2000);</script></head>"
                + "<body style='font-family:Arial,sans-serif;margin:0;padding:15px;background:#e5ddd5;'>"
                + "<h3 style='text-align:center;color:#075e54;margin-bottom:4px;'>CSEN 503 Real-Time Chat</h3>"
                + "<div style='text-align:center;font-size:13px;color:#444;margin-bottom:8px;'>" + chatHeading + "</div>"
                + authHtml
                + "<form method='GET' action='/' style='max-width:500px;margin:0 auto 6px auto;display:flex;gap:6px;'>"
                + "<input type='text' name='peer' value='" + escapeHtml(peer) + "' placeholder='Peer ID, g_1, or ALL' style='width:70%;padding:8px;border-radius:8px;border:1px solid #ccc;'/><button type='submit' style='padding:8px 12px;border-radius:8px;border:none;background:#075e54;color:#fff;'>Switch</button></form>"
                + "<div style='max-width:500px;margin:0 auto 8px auto;font-size:12px;color:#333;'><b>Chats:</b> " + userButtonsHtml + "</div>"
                + groupControlsHtml
                + "<div id='chatHistory' style='max-width:500px;margin:0 auto;height:280px;overflow-y:auto;background:#efeae2;padding:10px;border-radius:10px;border:1px solid #ccc;'>"
                + (historyHtml.length() > 0 ? historyHtml : "<p style='color:#888;text-align:center;margin-top:105px;'>No messages in this chat log yet.</p>") + "</div>";
        if (authenticated) {
            html += "<form action='/send' method='POST' style='max-width:500px;margin:12px auto 0 auto;display:flex;gap:8px;'>"
                    + "<input type='hidden' name='peer' value='" + escapeHtml(peer) + "'/><input id='msgInput' type='text' name='msg' placeholder='Type a message...' autocomplete='off' required style='flex:1;padding:12px;font-size:16px;border-radius:20px;border:1px solid #ccc;'/>"
                    + "<input type='hidden' id='sentAtMs' name='sentAtMs' value=''/><button type='submit' onclick=\"document.getElementById('sentAtMs').value=Date.now();\" style='padding:12px 20px;font-size:16px;background:#128c7e;color:#fff;border:none;border-radius:20px;font-weight:bold;'>Send</button></form>";
        }
        html += "<div id='metricsBar' style='max-width:500px;margin:10px auto 0 auto;font-size:12px;color:#333;background:#fff;padding:8px 12px;border-radius:8px;'>Active: " + activeCount
                + " | Msgs: " + server.totalMessages.get() + " | Throughput: " + String.format(Locale.US, "%.2f msg/s", getThroughputMsgPerSec())
                + " | Avg Latency: " + String.format(Locale.US, "%.1f ms", getAvgLatencyMs()) + "</div></body></html>";
        writeHttpResponse(rawOut, 200, "OK", "text/html; charset=UTF-8", html.getBytes(StandardCharsets.UTF_8), setCookieHeaders);
    }

    private static List<ChatMessage> getVisibleMessages(String user, String peer) {
        GroupRoom group = UserAccount.resolveGroup(peer);
        if ("ALL".equalsIgnoreCase(peer)) {
            synchronized (server.groupMessages) { return new ArrayList<>(server.groupMessages); }
        }
        if (group != null) {
            if (!group.members.contains(user)) return null;
            synchronized (group.messages) { return new ArrayList<>(group.messages); }
        }
        List<ChatMessage> log = server.userLogs.get(user + "::" + peer);
        if (log == null) return Collections.emptyList();
        synchronized (log) { return new ArrayList<>(log); }
    }

    private static String renderMessages(List<ChatMessage> messages) {
        StringBuilder html = new StringBuilder();
        for (ChatMessage message : messages) {
            html.append("<div style='margin:8px 0;background:#fff;padding:10px 14px;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,0.1);font-size:15px;'><b>")
                    .append(escapeHtml(message.from)).append("</b> <span style='color:#777;font-size:12px;'>[")
                    .append(escapeHtml(message.protocol)).append(" #").append(message.seq).append("]</span>: ")
                    .append(escapeHtml(message.body)).append("</div>");
        }
        return html.toString();
    }

    private static void acknowledgeWebMessages(String user, List<ChatMessage> messages) {
        ConcurrentLinkedQueue<ChatMessage> queue = server.offlineQueues.get(user);
        if (queue == null || messages.isEmpty()) return;
        Set<Long> visibleSeqs = new HashSet<>();
        for (ChatMessage message : messages) visibleSeqs.add(message.seq);
        boolean changed = queue.removeIf(message -> visibleSeqs.contains(message.seq));
        if (changed) UserAccount.saveStateFile();
    }

    private static String createWebSession(String username) {
        byte[] bytes = new byte[32];
        server.RNG.nextBytes(bytes);
        String token = ClientHandler.toHex(bytes);
        server.webSessions.put(token, username);
        server.webSessionLastSeen.put(token, System.currentTimeMillis());
        return token;
    }

    private static void sendRedirect(OutputStream out, String location, String extraHeaders) throws IOException {
        String response = "HTTP/1.1 303 See Other\r\nLocation: " + location + "\r\n"
                + (extraHeaders == null ? "" : extraHeaders) + "Cache-Control: no-store\r\nConnection: close\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    private static void sendHttp(OutputStream out, int status, String reason, String contentType,
                                 String body, String extraHeaders) throws IOException {
        writeHttpResponse(out, status, reason, contentType, body.getBytes(StandardCharsets.UTF_8), extraHeaders);
    }

    private static void writeHttpResponse(OutputStream out, int status, String reason, String contentType,
                                          byte[] body, String extraHeaders) throws IOException {
        String response = "HTTP/1.1 " + status + " " + reason + "\r\nContent-Type: " + contentType
                + "\r\nContent-Length: " + body.length + "\r\nCache-Control: no-store\r\n"
                + "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
                + (extraHeaders == null ? "" : extraHeaders) + "Connection: close\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.UTF_8));
        out.write(body);
        out.flush();
    }

    static String buildMetricsJson() {
        return "{"
                + "\"timestamp\":\"" + Instant.now().toString() + "\","
                + "\"activeConnections\":" + server.getActiveConnectionsCount() + ","
                + "\"totalMessages\":" + server.totalMessages.get() + ","
                + "\"totalBytes\":" + server.totalBytes.get() + ","
                + "\"throughputMsgPerSec\":" + String.format(Locale.US, "%.2f", getThroughputMsgPerSec()) + ","
                + "\"avgLatencyMs\":" + String.format(Locale.US, "%.2f", getAvgLatencyMs())
                + "}";
    }

    private static double getThroughputMsgPerSec() {
        double elapsedSec = Math.max(0.1, (System.currentTimeMillis() - server.startTimeMs) / 1000.0);
        return server.totalMessages.get() / elapsedSec;
    }
    private static double getAvgLatencyMs() {
        long samples = server.latencySamples.get();
        return samples == 0 ? 0.0 : (double) server.totalLatencyMs.get() / samples;
    }
private static String escapeHtml(String str) {
        if (str == null) return "";
        return str.replace("&", "&amp;")
                  .replace("<", "&lt;")
                  .replace(">", "&gt;")
                  .replace("\"", "&quot;")
                  .replace("'", "&#x27;");
    }
}
