package com.elmpay.webhook.delivery;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

final class WebhookHttpResponseTest {
    @Test
    void returnsOnlyTheFinalStatusAndHeadersAfterInformationalResponses() throws Throwable {
        var result = parse("HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
                + "HTTP/1.1 100 Continue\r\n\r\n"
                + "HTTP/1.1 204 No Content\r\nX-Receipt: accepted\r\n\r\n");
        assertEquals(204, result.statusCode());
        assertEquals(Map.of("x-receipt", List.of("accepted")), result.headers());
    }

    @Test
    void preservesAFinalErrorAfterAnInformationalResponse() throws Throwable {
        var result = parse("HTTP/1.1 103 Early Hints\r\n\r\n"
                + "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 10\r\n\r\n");
        assertEquals(503, result.statusCode());
        assertEquals(Map.of("retry-after", List.of("10")), result.headers());
    }

    @Test
    void preservesAnImmediateFinalResponse() throws Throwable {
        var result = parse("HTTP/1.1 204 No Content\r\n\r\n");
        assertEquals(204, result.statusCode());
        assertEquals(Map.of(), result.headers());
    }

    @Test
    void rejectsAnInformationalResponseWithoutAFinalResponse() {
        assertThrows(IOException.class, () -> parse("HTTP/1.1 103 Early Hints\r\n\r\n"));
    }

    @Test
    void rejectsAnUnsolicitedUpgrade() {
        assertThrows(IOException.class,
                () -> parse("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"));
    }

    @Test
    void keepsOneHeaderBudgetAcrossInterimAndFinalResponses() {
        String header = "X-Padding: " + "a".repeat(33_000) + "\r\n\r\n";
        assertThrows(IOException.class, () -> parse("HTTP/1.1 103 Early Hints\r\n" + header
                + "HTTP/1.1 204 No Content\r\n" + header));
    }

    @Test
    void handlesAnInvalidStatusAsAnIoFailure() {
        assertThrows(IOException.class, () -> parse("HTTP/1.1 600 Invalid Code\r\n\r\n"));
    }

    private static WebhookDeliveryService.HttpResult parse(String response) throws Throwable {
        var method = WebhookDeliveryService.JdkTransport.class.getDeclaredMethod(
                "readResponse", InputStream.class);
        method.setAccessible(true);
        try (var input = new ByteArrayInputStream(response.getBytes(StandardCharsets.US_ASCII))) {
            return (WebhookDeliveryService.HttpResult) method.invoke(null, input);
        } catch (InvocationTargetException failure) {
            throw failure.getCause();
        }
    }
}
