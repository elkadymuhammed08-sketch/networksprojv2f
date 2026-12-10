package networks;

import java.io.*;
public class ChatMessage implements Serializable {
        private static final long serialVersionUID = 1L;
        public final long seq;
        public final String from;
        public final String to;
        public final String body;
        public final String protocol;
        public final long sentAtMs;

        public ChatMessage(long seq, String from, String to, String body, String protocol, long sentAtMs) {
            this.seq = seq;
            this.from = from;
            this.to = to;
            this.body = body;
            this.protocol = protocol;
            this.sentAtMs = sentAtMs;
        }

        public String toLineFrame() {
            return "MSG|" + seq + "|" + ClientHandler.escapeField(from) + "|" + ClientHandler.escapeField(to) + "|"
                    + ClientHandler.escapeField(protocol) + "|" + sentAtMs + "|" + ClientHandler.escapeField(body);
        }

        public String toJsonFrame() {
            return "{\"type\":\"MSG\""
                    + ",\"seq\":" + seq
                    + ",\"from\":\"" + ClientHandler.escapeJson(from) + "\""
                    + ",\"to\":\"" + ClientHandler.escapeJson(to) + "\""
                    + ",\"protocol\":\"" + ClientHandler.escapeJson(protocol) + "\""
                    + ",\"sentAtMs\":" + sentAtMs
                    + ",\"body\":\"" + ClientHandler.escapeJson(body) + "\"}";
        }

        public String formatForProtocol(String targetProto) {
            return "JSON_V1".equalsIgnoreCase(targetProto) ? toJsonFrame() : toLineFrame();
        }
    }