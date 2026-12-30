package com.ironcorelabs.tenantsecurity.kms.v1;

import java.io.FileReader;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TspServiceException;
import com.ironcorelabs.tenantsecurity.logdriver.v1.EventMetadata;
import com.ironcorelabs.tenantsecurity.logdriver.v1.UserEvent;
import com.sun.net.httpserver.HttpServer;
import org.apache.maven.model.Model;
import org.apache.maven.model.io.xpp3.MavenXpp3Reader;
import org.testng.annotations.Test;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.expectThrows;

@Test(groups = {"unit"})
public class TenantSecurityRequestTest {

  public void testSdkVersion() throws Exception {
    MavenXpp3Reader reader = new MavenXpp3Reader();
    Model model = reader.read(new FileReader("pom.xml"));
    assertEquals(TenantSecurityRequest.sdkVersion, model.getVersion());
  }

  public void testLogSecurityEventReleasesConnection() throws Exception {
    // The PHP and NodeJS clients expect a JSON null from this endpoint
    try (FakeTsp tsp = new FakeTsp(200, "null");
        TenantSecurityRequest request = new TenantSecurityRequest(tsp.url(), "key", 1, 1000)) {
      for (int i = 0; i < 3; i++) {
        request.logSecurityEvent(UserEvent.LOGIN, new EventMetadata("tenantId", "userId", "label"))
            .get(5, TimeUnit.SECONDS);
      }
    }
  }

  public void testUnauthorizedReleasesConnection() throws Exception {
    DocumentMetadata metadata = new DocumentMetadata("tenantId", "userId", "label");
    try (FakeTsp tsp = new FakeTsp(401, "{\"code\":101,\"message\":\"Unauthorized\"}");
        TenantSecurityRequest request = new TenantSecurityRequest(tsp.url(), "bad key", 1, 1000)) {
      for (int i = 0; i < 3; i++) {
        ExecutionException failure = expectThrows(ExecutionException.class,
            () -> request.unwrapKey("edek", metadata).get(5, TimeUnit.SECONDS));
        assertEquals(((TspServiceException) failure.getCause()).getErrorCode(),
            TenantSecurityErrorCodes.UNAUTHORIZED_REQUEST);
      }
    }
  }

  /** Local HTTP server that gives every request the same answer. */
  private static final class FakeTsp implements AutoCloseable {
    private final HttpServer server;

    FakeTsp(int status, String body) throws IOException {
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
      server.createContext("/", exchange -> {
        exchange.getRequestBody().readAllBytes();
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
      });
      server.start();
    }

    String url() {
      return "http://localhost:" + server.getAddress().getPort();
    }

    @Override
    public void close() {
      server.stop(0);
    }
  }
}
