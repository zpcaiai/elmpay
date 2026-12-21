package com.elmpay.gateway;

import com.elmpay.events.StrictJson;
import com.elmpay.payment.provider.MutualTlsContexts;
import com.elmpay.security.BoundedHttpTransport;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Pattern;
import javax.net.ssl.SSLParameters;

/** Vault Transit signing transport. The gateway never receives a private key or MAC key. */
final class VaultTransitSigning {
    private static final String TLS_PREFIX = "ELMPAY_VAULT_TRANSIT";
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(3);
    private static final int MAX_RESPONSE_BYTES = 256 * 1024;
    private static final int MAX_PAYLOAD_BYTES = 256 * 1024;
    private static final Pattern KEY_NAME = Pattern.compile("[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}");
    private static final Pattern VERSION = Pattern.compile("[1-9][0-9]{0,9}");

    enum Algorithm {
        EXPORT("ed25519", "sign", "signature", "", 64),
        PAYMENT_LINK("hmac", "hmac", "hmac", "/sha2-256", 32);

        final String type;
        final String operation;
        final String field;
        final String suffix;
        final int size;

        Algorithm(String type, String operation, String field, String suffix, int size) {
            this.type = type;
            this.operation = operation;
            this.field = field;
            this.suffix = suffix;
            this.size = size;
        }
    }

    record Signature(String keyVersion, String value) {}

    private record KeyVersions(int latest, int minSign, int minVerify) {}

    private final URI origin;
    private final HttpClient client;
    private final String keyName;
    private final String versionPrefix;
    private final String tokenFile;
    private final Algorithm algorithm;

    VaultTransitSigning(Map<String, String> environment, String prefix, Algorithm algorithm) {
        this.algorithm = algorithm;
        keyName = required(environment, prefix + "KEY");
        if (!KEY_NAME.matcher(keyName).matches()) {
            throw new IllegalStateException("Vault Transit key name is invalid");
        }
        versionPrefix = "vault-" + keyName + "-v";
        tokenFile = required(environment, prefix + "TOKEN_FILE");
        origin = httpsOrigin(required(environment, TLS_PREFIX + "_URL"));
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        client = HttpClient.newBuilder()
                .sslContext(MutualTlsContexts.fromEnvironment(environment, TLS_PREFIX, Clock.systemUTC()))
                .sslParameters(parameters)
                .proxy(HttpClient.Builder.NO_PROXY)
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(REQUEST_TIMEOUT)
                .build();
    }

    Signature sign(byte[] payload) {
        return signVersion(keyVersions().latest(), payload);
    }

    String activeKeyVersion() {
        return versionPrefix + keyVersions().latest();
    }

    Signature signWithVersion(String keyVersion, byte[] payload) {
        int version = versionNumber(keyVersion);
        KeyVersions versions = keyVersions();
        if (version < versions.minSign() || version < versions.minVerify()
                || version > versions.latest()) {
            throw new IllegalStateException("requested Vault Transit signing key version is unavailable");
        }
        return signVersion(version, payload);
    }

    boolean verify(String keyVersion, byte[] payload, String value) {
        int version = versionNumber(keyVersion);
        byte[] decoded = decode(value, Base64.getUrlDecoder(), Base64.getUrlEncoder().withoutPadding());
        if (version == 0 || decoded.length != algorithm.size) {
            return false;
        }
        KeyVersions versions = keyVersions();
        return version >= versions.minVerify() && version <= versions.latest()
                && verifyVersion(version, payload, decoded);
    }

    boolean ready() {
        byte[] probe = ("elmpay.vault-transit.readiness.v1:" + algorithm.type + ":" + keyName)
                .getBytes(StandardCharsets.US_ASCII);
        int version = keyVersions().latest();
        Signature signature = signVersion(version, probe);
        return verifyVersion(version, probe, Base64.getUrlDecoder().decode(signature.value()));
    }

    private Signature signVersion(int version, byte[] payload) {
        Map<?, ?> data = request(algorithm.operation, Map.of(
                "input", encodePayload(payload), "key_version", version));
        String expected = "vault:v" + version + ":";
        if (!(data.get(algorithm.field) instanceof String value) || !value.startsWith(expected)) {
            throw new IllegalStateException("Vault Transit returned a different key version");
        }
        byte[] decoded = decode(value.substring(expected.length()),
                Base64.getDecoder(), Base64.getEncoder());
        if (decoded.length != algorithm.size) {
            throw new IllegalStateException("Vault Transit returned an invalid signature");
        }
        return new Signature(versionPrefix + version,
                Base64.getUrlEncoder().withoutPadding().encodeToString(decoded));
    }

    private boolean verifyVersion(int version, byte[] payload, byte[] signature) {
        Map<?, ?> data = request("verify", Map.of("input", encodePayload(payload),
                algorithm.field, "vault:v" + version + ":" + Base64.getEncoder().encodeToString(signature)));
        if (!(data.get("valid") instanceof Boolean valid)) {
            throw new IllegalStateException("Vault Transit returned an invalid verification response");
        }
        return valid;
    }

    private KeyVersions keyVersions() {
        Map<?, ?> data = request("keys", null);
        if (!keyName.equals(data.get("name")) || !algorithm.type.equals(data.get("type"))
                || !Boolean.FALSE.equals(data.get("exportable"))
                || !Boolean.FALSE.equals(data.get("allow_plaintext_backup"))
                || !Boolean.FALSE.equals(data.get("derived"))) {
            throw new IllegalStateException("Vault Transit signing key does not meet key policy");
        }
        int latest = keyVersionField(data, "latest_version");
        int minSign = Math.max(1, keyVersionField(data, "min_encryption_version"));
        int minVerify = Math.max(1, keyVersionField(data, "min_decryption_version"));
        if (latest < minSign || latest < minVerify) {
            throw new IllegalStateException("Vault Transit signing key version range is invalid");
        }
        return new KeyVersions(latest, minSign, minVerify);
    }

    private Map<?, ?> request(String operation, Map<String, Object> body) {
        String token = MountedSecretFiles.readUtf8(tokenFile, "Vault Transit token", 4096);
        if (!token.matches("[A-Za-z0-9._-]+")) {
            throw new IllegalStateException("Vault Transit token has an invalid format");
        }
        String suffix = body == null ? "" : algorithm.suffix;
        HttpRequest.Builder request = HttpRequest.newBuilder(origin.resolve(
                "/v1/transit/" + operation + "/" + keyName + suffix))
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "application/json")
                .header("X-Vault-Token", token);
        if (body != null) {
            request.header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(StrictJson.canonical(body)));
        }
        try (var response = BoundedHttpTransport.send(client, request.build(), MAX_RESPONSE_BYTES)) {
            if (response.statusCode() != 200) {
                throw new IllegalStateException("Vault Transit request failed (HTTP "
                        + response.statusCode() + ")");
            }
            byte[] encoded = response.body();
            try {
                Object data = StrictJson.object(StandardCharsets.UTF_8.newDecoder()
                        .decode(ByteBuffer.wrap(encoded)).toString()).get("data");
                if (!(data instanceof Map<?, ?> object)) {
                    throw new IllegalStateException("Vault Transit response data is missing");
                }
                return object;
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Vault Transit request was interrupted", interrupted);
        } catch (IOException failure) {
            throw new IllegalStateException("Vault Transit transport failed", failure);
        } catch (IllegalArgumentException invalidJson) {
            throw new IllegalStateException("Vault Transit response is invalid");
        }
    }

    private static int keyVersionField(Map<?, ?> data, String name) {
        if (!(data.get(name) instanceof Number number)) {
            throw new IllegalStateException("Vault Transit key version field is missing");
        }
        try {
            int version = Integer.parseInt(number.toString());
            if (version >= 0) {
                return version;
            }
        } catch (NumberFormatException invalidVersion) {
            throw new IllegalStateException("Vault Transit key version is invalid");
        }
        throw new IllegalStateException("Vault Transit key version is invalid");
    }

    private int versionNumber(String value) {
        if (value == null || !value.startsWith(versionPrefix)) {
            return 0;
        }
        String version = value.substring(versionPrefix.length());
        if (!VERSION.matcher(version).matches() || Long.parseLong(version) > Integer.MAX_VALUE) {
            return 0;
        }
        return Integer.parseInt(version);
    }

    private byte[] decode(String value, Base64.Decoder decoder, Base64.Encoder encoder) {
        if (value == null || !value.matches("[A-Za-z0-9+/_=-]{1,88}")) {
            return new byte[0];
        }
        byte[] decoded;
        try {
            decoded = decoder.decode(value);
        } catch (IllegalArgumentException invalidBase64) {
            decoded = new byte[0];
        }
        return value.equals(encoder.encodeToString(decoded)) ? decoded : new byte[0];
    }

    private static String encodePayload(byte[] payload) {
        if (payload == null || payload.length == 0 || payload.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Vault Transit signing payload is out of bounds");
        }
        return Base64.getEncoder().encodeToString(payload);
    }

    private static URI httpsOrigin(String value) {
        URI uri = URI.create(value);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !(uri.getRawPath().isEmpty() || "/".equals(uri.getRawPath()))
                || uri.getPort() == 0 || uri.getPort() > 65535) {
            throw new IllegalStateException("Vault Transit URL must be an HTTPS origin");
        }
        return uri;
    }

    private static String required(Map<String, String> environment, String name) {
        String value = environment.get(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for Vault Transit signing");
        }
        return value;
    }
}
