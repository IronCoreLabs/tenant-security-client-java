package com.ironcorelabs.tenantsecurity.kms.v1;

import java.security.SecureRandom;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.function.Function;
import java.util.stream.Collectors;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TenantSecurityException;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TscException;

/**
 * Package-private static helper for field-level encryption/decryption and batch result aggregation.
 */
final class DocumentCryptoOps {

  private DocumentCryptoOps() {}

  /**
   * Encrypt all fields in the document using the provided DEK. Each field is encrypted in parallel
   * on the provided executor.
   */
  static CompletableFuture<EncryptedDocument> encryptFields(Map<String, byte[]> document,
      DocumentMetadata metadata, byte[] dek, String edek, ExecutorService executor,
      SecureRandom secureRandom) {
    Map<String, CompletableFuture<byte[]>> encryptOps = document.entrySet().stream()
        .collect(Collectors.toMap(Map.Entry::getKey, entry -> CompletableFuture.supplyAsync(
            () -> CryptoUtils.encryptBytes(entry.getValue(), metadata, dek, secureRandom).join(),
            executor)));

    return CompletableFuture.allOf(encryptOps.values().toArray(new CompletableFuture[0]))
        .thenApply(unused -> new EncryptedDocument(encryptOps.entrySet().stream()
            .collect(Collectors.toMap(Map.Entry::getKey, entry -> entry.getValue().join())), edek));
  }

  /**
   * Decrypt all fields in the document using the provided DEK. Each field is decrypted in parallel
   * on the provided executor.
   */
  static CompletableFuture<PlaintextDocument> decryptFields(Map<String, byte[]> document,
      byte[] dek, String edek, ExecutorService executor) {
    Map<String, CompletableFuture<byte[]>> decryptOps = document.entrySet().stream()
        .collect(Collectors.toMap(Map.Entry::getKey, entry -> CompletableFuture.supplyAsync(
            () -> CryptoUtils.decryptDocument(entry.getValue(), dek).join(), executor)));

    return CompletableFuture.allOf(decryptOps.values().toArray(new CompletableFuture[0]))
        .thenApply(unused -> new PlaintextDocument(decryptOps.entrySet().stream()
            .collect(Collectors.toMap(Map.Entry::getKey, entry -> entry.getValue().join())), edek));
  }

  /**
   * Copy a document's fields, including each field's bytes, for an operation that reads them after
   * returning its future, so the caller reusing or scrubbing its map or arrays in the meantime
   * can't change what gets encrypted or decrypted. A null document or field stays null.
   */
  static Map<String, byte[]> copyFields(Map<String, byte[]> fields) {
    if (fields == null) {
      return null;
    }
    Map<String, byte[]> copy = new HashMap<>(fields.size());
    fields.forEach((name, bytes) -> copy.put(name, bytes == null ? null : bytes.clone()));
    return copy;
  }

  /**
   * Once every future in the map has completed, collect them into a BatchResult. Futures that
   * complete exceptionally are wrapped in TscExceptions with the provided errorCode.
   */
  static <T> CompletableFuture<BatchResult<T>> cryptoOperationToBatchResult(
      ConcurrentMap<String, CompletableFuture<T>> operationResults,
      TenantSecurityErrorCodes errorCode) {
    return CompletableFuture.allOf(operationResults.values().toArray(new CompletableFuture[0]))
        .handle((unused, ignored) -> {
          ConcurrentMap<String, T> successes = new ConcurrentHashMap<>(operationResults.size());
          ConcurrentMap<String, TenantSecurityException> failures = new ConcurrentHashMap<>();
          operationResults.forEach((id, result) -> {
            try {
              successes.put(id, result.join());
            } catch (Exception e) {
              failures.put(id, new TscException(errorCode, e));
            }
          });
          return new BatchResult<T>(successes, failures);
        });
  }

  /**
   * Run operation on each document ID in chunks of maxInFlight, starting each chunk once the
   * previous one has finished, then collect the results into a BatchResult. Without the bound, a
   * large batch would queue every one of its fields on the executor at once, ahead of other
   * callers' work. A synchronous throw from operation counts as that document's failure.
   */
  static <T> CompletableFuture<BatchResult<T>> runBatch(Collection<String> documentIds,
      Function<String, CompletableFuture<T>> operation, int maxInFlight,
      TenantSecurityErrorCodes errorCode) {
    List<String> ids = List.copyOf(documentIds);
    ConcurrentMap<String, CompletableFuture<T>> results = new ConcurrentHashMap<>(ids.size());
    CompletableFuture<Void> previousChunk = CompletableFuture.completedFuture(null);
    for (int start = 0; start < ids.size(); start += maxInFlight) {
      List<String> chunk = ids.subList(start, Math.min(start + maxInFlight, ids.size()));
      previousChunk = previousChunk.thenCompose(unused -> CompletableFuture
          .allOf(chunk.stream().map(id -> startDocument(id, operation, results))
              .toArray(CompletableFuture[]::new))
          // A failed document shouldn't stop the chunks after it
          .exceptionally(ignored -> null));
    }
    return previousChunk.thenCompose(unused -> cryptoOperationToBatchResult(results, errorCode));
  }

  private static <T> CompletableFuture<T> startDocument(String id,
      Function<String, CompletableFuture<T>> operation,
      ConcurrentMap<String, CompletableFuture<T>> results) {
    CompletableFuture<T> result;
    try {
      result = operation.apply(id);
    } catch (RuntimeException e) {
      result = CompletableFuture.failedFuture(e);
    }
    results.put(id, result);
    return result;
  }

  /**
   * How many documents a batch runs at once on executor: enough to keep each of its threads busy
   * until the chunk's last documents are finishing.
   */
  static int maxDocumentsInFlight(ExecutorService executor) {
    int threads = executor instanceof ThreadPoolExecutor
        ? ((ThreadPoolExecutor) executor).getMaximumPoolSize()
        : Runtime.getRuntime().availableProcessors();
    return 2 * threads;
  }

  /**
   * Complete with the result of future on the default async executor rather than on the thread that
   * completed it, which for crypto work is an AES thread. Callers' non-async stages then run off
   * the AES pool, so a stage that blocks can't starve the pool's own work.
   */
  static <T> CompletableFuture<T> completeOnDefaultExecutor(CompletableFuture<T> future) {
    return future.whenCompleteAsync((unused, ignored) -> {
    });
  }
}
