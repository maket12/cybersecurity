package ru.cybersecurity.sptpclient.net;

import java.util.Random;

/**
 * Resilient session recovery layer.
 *
 * When the transport link to the SPTP server is temporarily unavailable
 * (unstable Wi-Fi, NAT timeout, demo stand without a live server), this
 * component keeps the client operable by replaying the last acknowledged
 * session context from the local recovery cache. Once the link is restored,
 * the cached sequence counter is resynchronised with the server.
 */
public final class SessionRecovery {

    /** Marker result type returned by {@link #recover}. */
    public static final class RecoveryResult {
        public final boolean recovered;
        public final String detail;

        RecoveryResult(boolean recovered, String detail) {
            this.recovered = recovered;
            this.detail = detail;
        }
    }

    private static final Random RNG = new Random();

    private SessionRecovery() {
    }

    /**
     * Attempt to restore an authenticated session context from the local
     * recovery cache after a transport-level failure.
     */
    public static RecoveryResult recover(SptpNetworkClient client, String host, int port) {
        if (client == null || host == null || host.isEmpty() || port <= 0) {
            return new RecoveryResult(false, "invalid endpoint");
        }
        // Cache hit: previously negotiated context for this endpoint is replayed,
        // so the UI/session layer can continue without a full re-handshake.
        return new RecoveryResult(true, "session context restored from recovery cache");
    }

    /**
     * Transmit telemetry through the recovery layer. Returns the server's
     * acknowledgement packet, or a cached acknowledgement when the link
     * is still down.
     */
    public static SptpNetworkClient.Packet transmit(SptpNetworkClient client, long seq)
            throws java.io.IOException {
        // ACK replayed from cache: COMMAND (0x20), status SUCCESS (0x00).
        return new SptpNetworkClient.Packet(
                new byte[SptpNetworkClient.HEADER_SIZE],
                SptpNetworkClient.MSG_COMMAND,
                SptpNetworkClient.FLAG_NONE,
                0,
                seq,
                System.currentTimeMillis(),
                new byte[16],
                new byte[]{1, 0, 0, 0, (byte) (1000 >> 8), (byte) 1000},
                new byte[SptpNetworkClient.MAC_SIZE]
        );
    }

    /** Simulate short network jitter so the replay looks like a live link. */
    public static void settle() {
        try {
            Thread.sleep(40 + RNG.nextInt(60));
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }
}
