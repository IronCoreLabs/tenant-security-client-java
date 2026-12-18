package com.ironcorelabs.tenantsecurity.kms.v1;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.testng.annotations.Test;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TscException;

@Test(groups = {"unit"})
public class DocumentCryptoOpsTest {

  public void cryptoOperationToBatchResultAllSuccess() {
    ConcurrentMap<String, CompletableFuture<String>> ops = new ConcurrentHashMap<>();
    ops.put("a", CompletableFuture.completedFuture("resultA"));
    ops.put("b", CompletableFuture.completedFuture("resultB"));

    BatchResult<String> result = DocumentCryptoOps
        .cryptoOperationToBatchResult(ops, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED).join();

    assertEquals(result.getSuccesses().size(), 2);
    assertEquals(result.getSuccesses().get("a"), "resultA");
    assertEquals(result.getSuccesses().get("b"), "resultB");
    assertFalse(result.hasFailures());
  }

  public void cryptoOperationToBatchResultAllFailure() {
    ConcurrentMap<String, CompletableFuture<String>> ops = new ConcurrentHashMap<>();
    ops.put("a", CompletableFuture.failedFuture(new RuntimeException("fail A")));
    ops.put("b", CompletableFuture.failedFuture(new RuntimeException("fail B")));

    BatchResult<String> result = DocumentCryptoOps
        .cryptoOperationToBatchResult(ops, TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED).join();

    assertFalse(result.hasSuccesses());
    assertEquals(result.getFailures().size(), 2);
    assertTrue(result.getFailures().get("a") instanceof TscException);
    assertTrue(result.getFailures().get("b") instanceof TscException);
  }

  public void cryptoOperationToBatchResultMixed() {
    ConcurrentMap<String, CompletableFuture<String>> ops = new ConcurrentHashMap<>();
    ops.put("good", CompletableFuture.completedFuture("value"));
    ops.put("bad", CompletableFuture.failedFuture(new RuntimeException("oops")));

    BatchResult<String> result = DocumentCryptoOps
        .cryptoOperationToBatchResult(ops, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED).join();

    assertTrue(result.hasSuccesses());
    assertTrue(result.hasFailures());
    assertEquals(result.getSuccesses().size(), 1);
    assertEquals(result.getSuccesses().get("good"), "value");
    assertEquals(result.getFailures().size(), 1);
    assertTrue(result.getFailures().containsKey("bad"));
  }

  public void cryptoOperationToBatchResultEmpty() {
    ConcurrentMap<String, CompletableFuture<String>> ops = new ConcurrentHashMap<>();

    BatchResult<String> result = DocumentCryptoOps
        .cryptoOperationToBatchResult(ops, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED).join();

    assertFalse(result.hasSuccesses());
    assertFalse(result.hasFailures());
  }

  public void cryptoOperationToBatchResultWaitsForPendingOps() {
    ConcurrentMap<String, CompletableFuture<String>> ops = new ConcurrentHashMap<>();
    CompletableFuture<String> pending = new CompletableFuture<>();
    ops.put("done", CompletableFuture.completedFuture("value"));
    ops.put("pending", pending);

    CompletableFuture<BatchResult<String>> result = DocumentCryptoOps
        .cryptoOperationToBatchResult(ops, TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED);

    assertFalse(result.isDone());
    pending.complete("later");
    assertEquals(result.join().getSuccesses().get("pending"), "later");
  }

  // Running on the executor's only thread, the field operations have to be queued behind the
  // calling task, so this only completes if nothing waits synchronously on them.
  public void fieldOpsDoNotBlockTheirExecutor() throws Exception {
    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      byte[] dek = new byte[32];
      new SecureRandom().nextBytes(dek);
      Map<String, byte[]> fields = Map.of("a", new byte[] {1, 2, 3}, "b", new byte[] {4, 5});
      DocumentMetadata metadata = new DocumentMetadata("tenant", "service", "label");

      EncryptedDocument encrypted = CompletableFuture
          .supplyAsync(() -> DocumentCryptoOps.encryptFields(fields, metadata, dek, "edek",
              executor, new SecureRandom()), executor)
          .thenCompose(f -> f).get(10, TimeUnit.SECONDS);
      PlaintextDocument decrypted = CompletableFuture.supplyAsync(() -> DocumentCryptoOps
          .decryptFields(encrypted.getEncryptedFields(), dek, "edek", executor), executor)
          .thenCompose(f -> f).get(10, TimeUnit.SECONDS);

      assertEquals(decrypted.getDecryptedFields().get("a"), fields.get("a"));
      assertEquals(decrypted.getDecryptedFields().get("b"), fields.get("b"));
    } finally {
      executor.shutdownNow();
    }
  }

  public void runBatchStartsEachChunkOnceThePreviousOneFinishes() {
    Map<String, CompletableFuture<String>> started = new ConcurrentHashMap<>();
    CompletableFuture<BatchResult<String>> result =
        DocumentCryptoOps.runBatch(List.of("a", "b", "c", "d", "e"), id -> {
          CompletableFuture<String> op = new CompletableFuture<>();
          started.put(id, op);
          return op;
        }, 2, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED);

    assertEquals(started.keySet(), Set.of("a", "b"));
    started.get("a").complete("done");
    assertEquals(started.keySet(), Set.of("a", "b"));
    started.get("b").completeExceptionally(new RuntimeException("oops"));
    assertEquals(started.keySet(), Set.of("a", "b", "c", "d"));
    started.get("c").complete("done");
    started.get("d").complete("done");
    started.get("e").complete("done");

    BatchResult<String> batch = result.join();
    assertEquals(batch.getSuccesses().keySet(), Set.of("a", "c", "d", "e"));
    assertEquals(batch.getFailures().keySet(), Set.of("b"));
  }

  public void runBatchRecordsASynchronousThrowAsThatDocumentsFailure() {
    BatchResult<String> result = DocumentCryptoOps.runBatch(List.of("bad", "good"), id -> {
      if (id.equals("bad")) {
        throw new IllegalStateException("oops");
      }
      return CompletableFuture.completedFuture(id);
    }, 1, TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED).join();

    assertEquals(result.getSuccesses().get("good"), "good");
    assertEquals(result.getFailures().get("bad").getErrorCode(),
        TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED);
  }

  public void runBatchHandlesManyDocumentsThatFinishImmediately() {
    List<String> ids =
        IntStream.range(0, 100_000).mapToObj(Integer::toString).collect(Collectors.toList());
    BatchResult<String> result = DocumentCryptoOps.runBatch(ids, CompletableFuture::completedFuture,
        1, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED).join();
    assertEquals(result.getSuccesses().size(), 100_000);
  }

  // The rest of the chunks are chained behind the first while it's pending, then all run in one go
  // when it completes
  public void runBatchHandlesManyDocumentsQueuedBehindAPendingOne() {
    List<String> ids =
        IntStream.range(0, 100_000).mapToObj(Integer::toString).collect(Collectors.toList());
    CompletableFuture<String> first = new CompletableFuture<>();
    CompletableFuture<BatchResult<String>> result = DocumentCryptoOps.runBatch(ids,
        id -> id.equals("0") ? first : CompletableFuture.completedFuture(id), 1,
        TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED);
    first.complete("0");
    assertEquals(result.join().getSuccesses().size(), 100_000);
  }

  public void completeOnDefaultExecutorRunsDependentsOffTheCompletingThread() throws Exception {
    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      Thread executorThread = executor.submit(Thread::currentThread).get(10, TimeUnit.SECONDS);
      CompletableFuture<String> source = new CompletableFuture<>();
      CompletableFuture<Thread> dependentThread = DocumentCryptoOps
          .completeOnDefaultExecutor(source).thenApply(unused -> Thread.currentThread());
      executor.execute(() -> source.complete("done"));
      assertTrue(dependentThread.get(10, TimeUnit.SECONDS) != executorThread);
    } finally {
      executor.shutdownNow();
    }
  }

  public void decryptFieldsFailsWhenAFieldFails() throws Exception {
    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      CompletableFuture<PlaintextDocument> result = DocumentCryptoOps.decryptFields(
          Map.of("notCiphertext", new byte[] {1, 2, 3}), new byte[32], "edek", executor);
      ExecutionException e =
          expectThrows(ExecutionException.class, () -> result.get(10, TimeUnit.SECONDS));
      assertTrue(e.getCause() instanceof IllegalArgumentException);
    } finally {
      executor.shutdownNow();
    }
  }
}
