package com.ironcorelabs.tenantsecurity.kms.v1;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.fail;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import com.ironcorelabs.tenantsecurity.TestUtils;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TenantSecurityException;
import com.ironcorelabs.tenantsecurity.logdriver.v1.EventMetadata;
import com.ironcorelabs.tenantsecurity.logdriver.v1.UserEvent;
import org.testng.annotations.Test;

@Test(groups = {"local-integration"})
public class LocalRoundTrip {
  private void assertEqualBytes(byte[] one, byte[] two) throws Exception {
    assertEquals(new String(one, "UTF-8"), new String(two, "UTF-8"));
  }

  private Map<String, byte[]> getRoundtripDataToEncrypt() throws Exception {
    Map<String, byte[]> documentMap = new HashMap<>();
    documentMap.put("doc1", "Encrypt these bytes!".getBytes("UTF-8"));
    documentMap.put("doc2", "And these bytes!".getBytes("UTF-8"));
    documentMap.put("doc3", "And my axe!".getBytes("UTF-8"));
    return documentMap;
  }

  public void roundtripTest() throws Exception {
    Map<String, String> customFields = new HashMap<>();
    customFields.put("org_name", "Cisco");
    customFields.put("attachment_name", "thongsong.mp3");

    DocumentMetadata context = new DocumentMetadata(TestSettings.TENANT_ID, "integrationTest",
        "sample", customFields, "customRayID");
    Map<String, byte[]> documentMap = getRoundtripDataToEncrypt();

    CompletableFuture<PlaintextDocument> roundtrip =
        TestUtils.createTscWithAllowInsecure(TestSettings.TSP_URL, TestSettings.API_KEY)
            .thenCompose(client -> {

              try {
                return client.encrypt(documentMap, context).thenCompose(encryptedResults -> {
                  System.out.println(encryptedResults.getEdek());
                  Map<String, byte[]> fields = encryptedResults.getEncryptedFields();
                  System.out.println(Arrays.toString(fields.get("doc1")));
                  System.out.println(Arrays.toString(fields.get("doc2")));
                  System.out.println(Arrays.toString(fields.get("doc3")));
                  return client.decrypt(encryptedResults, context);
                });
              } catch (Exception e) {
                throw new CompletionException(e);
              }
            });

    try {
      Map<String, byte[]> decryptedValuesMap = roundtrip.get().getDecryptedFields();
      assertEqualBytes(decryptedValuesMap.get("doc1"), documentMap.get("doc1"));
      assertEqualBytes(decryptedValuesMap.get("doc2"), documentMap.get("doc2"));
      assertEqualBytes(decryptedValuesMap.get("doc3"), documentMap.get("doc3"));
    } catch (ExecutionException e) {
      if (e.getCause() instanceof TenantSecurityException) {
        TenantSecurityException kmsError = (TenantSecurityException) e.getCause();
        TenantSecurityErrorCodes errorCode = kmsError.getErrorCode();
        System.out.println("\nError Message: " + kmsError.getMessage());
        System.out.println("\nError Code: " + errorCode.getCode());
        System.out.println("\nError Code Info: " + errorCode.getMessage() + "\n");
      }
      throw e;
    }

  }

  public void logSecurityEventBadTenant() throws Exception {

    EventMetadata metadata =
        new EventMetadata("bad-tenant-id", "integrationTest", "sample", "app-request-id");

    // even though this tenant is bad, the response here will be success as the security
    // event was enqueued for further processing.
    CompletableFuture<Void> logEvent =
        TestUtils.createTscWithAllowInsecure(TestSettings.TSP_URL, TestSettings.API_KEY)
            .thenCompose(client -> {
              return client.logSecurityEvent(UserEvent.ADD, metadata);
            });

    try {
      logEvent.get();
    } catch (Exception e) {
      fail("Security Event logging should not fail");
    }
  }
}
