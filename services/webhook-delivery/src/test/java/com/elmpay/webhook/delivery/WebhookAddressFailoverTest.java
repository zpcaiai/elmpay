package com.elmpay.webhook.delivery;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class WebhookAddressFailoverTest {
    private static final String HOST = "hooks.example.test";
    private static final String BODY = "{\"event\":true}";
    private static SSLContext tls;

    @BeforeAll
    static void prepareTls(@TempDir Path directory) throws Exception {
        Path storePath = directory.resolve("webhook-fixture.p12");
        String testPassword = "fixture-only";
        var keytool = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "fixture", "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=" + HOST, "-ext", "SAN=dns:" + HOST, "-validity", "2",
                "-storetype", "PKCS12", "-keystore", storePath.toString(),
                "-storepass", testPassword, "-noprompt")
                .redirectErrorStream(true).redirectOutput(directory.resolve("keytool.log").toFile())
                .start();
        try {
            assertTrue(keytool.waitFor(30, TimeUnit.SECONDS), "fixture keytool timed out");
            assertEquals(0, keytool.exitValue());
        } finally {
            if (keytool.isAlive()) {
                keytool.destroyForcibly();
                assertTrue(keytool.waitFor(5, TimeUnit.SECONDS), "fixture keytool did not stop");
            }
        }
        var store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(storePath)) {
            store.load(input, testPassword.toCharArray());
        }
        var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, testPassword.toCharArray());
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        tls = SSLContext.getInstance("TLSv1.3");
        tls.init(keys.getKeyManagers(), trust.getTrustManagers(), null);
    }

    @Test
    void retriesAnotherPinnedAddressWhenConnectFailsBeforePost() throws Exception {
        var result = exercise(true);
        assertNull(result.failure());
        assertEquals(204, result.response().statusCode());
        assertEquals(2, result.connections());
        assertEquals(1, result.posts());
    }

    @Test
    void neverPostsAgainWhenTheFirstRecipientClosesWithoutAResponse() throws Exception {
        var result = exercise(false);
        assertAll(
                () -> assertNotNull(result.failure()),
                () -> assertNull(result.response()),
                () -> assertEquals(1, result.connections()),
                () -> assertEquals(1, result.posts()));
    }

    private static Observation exercise(boolean rejectFirstConnect) throws Exception {
        var loopback = InetAddress.getLoopbackAddress();
        var attempts = new AtomicInteger();
        try (var server = (SSLServerSocket) tls.getServerSocketFactory()
                    .createServerSocket(0, 2, loopback);
                var worker = Executors.newSingleThreadExecutor()) {
            server.setSoTimeout(2_000);
            var posts = worker.submit(() -> receivePosts(server, !rejectFirstConnect));
            var localAddress = new InetSocketAddress(loopback, server.getLocalPort());
            var transport = new WebhookDeliveryService.JdkTransport(Duration.ofSeconds(2),
                    () -> new Socket() {
                        @Override
                        public void connect(SocketAddress endpoint, int timeout) throws IOException {
                            if (attempts.incrementAndGet() == 1 && rejectFirstConnect) {
                                throw new ConnectException("fixture rejected the first connection");
                            }
                            super.connect(localAddress, timeout);
                        }
                    }, tls.getSocketFactory());
            var uri = URI.create("https://" + HOST + "/hook");
            // Only the fixture sockets remap the validated addresses to loopback.
            var policy = new WebhookDeliveryService.EndpointPolicy(Set.of(HOST),
                    host -> new InetAddress[] {InetAddress.getByAddress(new byte[] {8, 8, 8, 8}),
                            InetAddress.getByAddress(new byte[] {1, 1, 1, 1})});
            var target = policy.validate(uri);
            WebhookDeliveryService.HttpResult response = null;
            IOException failure = null;
            try (var request = new WebhookDeliveryService.OutboundRequest(target, Map.of(),
                    BODY.getBytes(StandardCharsets.US_ASCII), Duration.ofSeconds(3))) {
                try {
                    response = transport.send(request);
                } catch (IOException exception) {
                    failure = exception;
                }
            }
            return new Observation(attempts.get(), posts.get(8, TimeUnit.SECONDS), response, failure);
        }
    }

    private static int receivePosts(SSLServerSocket server, boolean dropFirstResponse)
            throws IOException {
        int posts = 0;
        while (posts < 2) {
            SSLSocket accepted;
            try {
                accepted = (SSLSocket) server.accept();
            } catch (SocketTimeoutException exception) {
                if (posts == 1 && dropFirstResponse) {
                    return posts;
                }
                throw exception;
            }
            try (var socket = accepted) {
                socket.setSoTimeout(3_000);
                var reader = new BufferedReader(new InputStreamReader(socket.getInputStream(),
                        StandardCharsets.US_ASCII));
                assertEquals("POST /hook HTTP/1.1", reader.readLine());
                String header = reader.readLine();
                while (header != null && !header.isEmpty()) {
                    header = reader.readLine();
                }
                assertEquals("", header);
                for (int i = 0; i < BODY.length(); i++) {
                    assertEquals((int) BODY.charAt(i), reader.read());
                }
                posts++;
                if (!dropFirstResponse || posts == 2) {
                    socket.getOutputStream().write("HTTP/1.1 204 No Content\r\n\r\n"
                            .getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().flush();
                    return posts;
                }
            }
        }
        return posts;
    }

    private record Observation(int connections, int posts,
            WebhookDeliveryService.HttpResult response, IOException failure) { }
}
