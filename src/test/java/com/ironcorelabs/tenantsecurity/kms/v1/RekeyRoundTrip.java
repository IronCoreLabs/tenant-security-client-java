package com.ironcorelabs.tenantsecurity.kms.v1;

import static org.testng.Assert.assertEquals;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TenantSecurityException;
import org.testng.annotations.Test;

@Test(groups = {"local-integration"})
public class RekeyRoundTrip {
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
    customFields.put("org_name", "ICL");
    customFields.put("attachment_name", "secret_music_file.mp3");

    DocumentMetadata metadata = new DocumentMetadata(TestSettings.TENANT_ID, "integrationTest",
        "sample", customFields, "customRayID");
    Map<String, byte[]> documentMap = getRoundtripDataToEncrypt();

    try {
      TenantSecurityClient client =
          new TenantSecurityClient.Builder(TestSettings.TSP_URL, TestSettings.API_KEY)
              .allowInsecureHttp(true).build();
      CompletableFuture<PlaintextDocument> roundtrip =
          client.encrypt(documentMap, metadata).thenCompose(encryptedDocument -> {
            return client
                .rekeyEdek(encryptedDocument.getEdek(), metadata, TestSettings.NEW_TENANT_ID)
                .thenCompose(rekeyedEdek -> {
                  DocumentMetadata newMetadata = new DocumentMetadata(TestSettings.NEW_TENANT_ID,
                      "integrationTest", "sample", customFields, "customRayID");
                  EncryptedDocument newDocument =
                      new EncryptedDocument(encryptedDocument.getEncryptedFields(), rekeyedEdek);
                  return client.decrypt(newDocument, newMetadata);
                });
          });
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
}
