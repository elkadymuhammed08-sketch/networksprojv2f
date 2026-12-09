package networks;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;


public class ClientSession {
        final String connId;
        volatile String userId;
        volatile String protocol;
        final Socket socket;
        final PrintWriter out;
        final AtomicLong lastAckSeq = new AtomicLong(0);
        final AtomicLong highestSentSeq = new AtomicLong(0);
        final Set<Long> sentSeqs = ConcurrentHashMap.newKeySet();
        volatile long lastActivityMs = System.currentTimeMillis();
        volatile boolean online = true;
        volatile boolean authenticated = false;

        ClientSession(String connId, String userId, String protocol, Socket socket, PrintWriter out) {
            this.connId = connId;
            this.userId = userId;
            this.protocol = protocol;
            this.socket = socket;
            this.out = out;
        }

        synchronized boolean sendFrame(String frame) {
            if (!online || out == null || socket == null || socket.isClosed()) {
                online = false;
                return false;
            }
            try {
                out.println(frame);
                out.flush();
                if (out.checkError()) {
                    online = false;
                    return false;
                }
                byte[] bytes = (frame + "\n").getBytes(StandardCharsets.UTF_8);
                server.totalBytes.addAndGet(bytes.length);
                return true;
            } catch (Exception e) {
                online = false;
                return false;
            }
        }

        void closeQuietly() {
            online = false;
            try {
                if (socket != null && !socket.isClosed()) {
                    socket.close();
                }
            } catch (IOException ignored) {
            }
        }
    }
