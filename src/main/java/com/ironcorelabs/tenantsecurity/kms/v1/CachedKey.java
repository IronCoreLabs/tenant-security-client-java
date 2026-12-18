package com.ironcorelabs.tenantsecurity.kms.v1;

import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TenantSecurityException;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TscException;

/**
 * Holds a cached DEK (Document Encryption Key) for repeated encrypt and decrypt operations without
 * making additional TSP wrap/unwrap calls. All documents encrypted with this instance will share
 * the same DEK/EDEK pair. The DEK is securely zeroed when close() is called.
 *
 * <p>
 * This class is thread-safe and can be used concurrently for multiple encrypt and decrypt
 * operations. Once closed, new operations will fail; operations already in progress still finish.
 *
 * <p>
 * <b>Expiration:</b> This cached key automatically expires after a short time period. Caching a DEK
 * for long-term use is not supported as it would undermine the security benefits of key wrapping.
 * The cached key is intended for short-lived batch operations where multiple documents need to be
 * encrypted or decrypted in quick succession with the same key. Use {@link #isExpired()} to check
 * expiration status.
 *
 * <p>
 * Instances are created via {@link TenantSecurityClient#createCachedEncryptor},
 * {@link TenantSecurityClient#createCachedDecryptor},
 * {@link TenantSecurityClient#withCachedEncryptor}, or
 * {@link TenantSecurityClient#withCachedDecryptor}. See those methods for usage examples.
 *
 * @see TenantSecurityClient#createCachedEncryptor(DocumentMetadata)
 * @see TenantSecurityClient#createCachedDecryptor(String, DocumentMetadata)
 */
public final class CachedKey implements CachedEncryptor, CachedDecryptor {

  // Maximum time the cached key can be used before it expires
  private static final Duration TIMEOUT = Duration.ofMinutes(1);

  private static final String EDEK_MISMATCH_MESSAGE = "EDEK does not match the cached EDEK. "
      + "This CachedKey can only decrypt documents with matching EDEKs.";

  // The cached DEK bytes - zeroed on close()
  private final byte[] dek;

  // The EDEK associated with the cached DEK
  private final String edek;

  // Executor for async field encryption/decryption operations
  private final ExecutorService encryptionExecutor;

  // Secure random for IV generation during encryption
  private final SecureRandom secureRandom;

  // For reporting operations on close
  private final TenantSecurityRequest requestService;
  private final DocumentMetadata metadata;

  // Flag to track if close() has been called
  private final AtomicBoolean closed = new AtomicBoolean(false);

  // Protects the DEK from being read (copied) while close() is zeroing it
  private final Object dekLock = new Object();

  // When this cached key was created - used for timeout enforcement
  private final Instant createdAt;

  // Count of successful encrypt operations performed
  private final AtomicInteger encryptCount = new AtomicInteger(0);

  // Count of successful decrypt operations performed
  private final AtomicInteger decryptCount = new AtomicInteger(0);

  // Operations started but not yet finished, so close() can report them once they finish
  private final AtomicInteger inFlight = new AtomicInteger(0);

  // Set once the counts have been reported to the TSP
  private final AtomicBoolean reported = new AtomicBoolean(false);

  // Documents a batch operation keeps in flight on the encryption executor
  private final int maxDocumentsInFlight;

  /**
   * Package-private constructor. Use TenantSecurityClient.createCachedEncryptor() or
   * TenantSecurityClient.createCachedDecryptor() to create instances.
   *
   * @param dek The document encryption key bytes (will be copied)
   * @param edek The encrypted document encryption key string
   * @param encryptionExecutor Executor for async encryption/decryption operations
   * @param secureRandom Secure random for IV generation
   * @param requestService TSP request service for reporting operations on close
   * @param metadata Document metadata for reporting operations on close
   */
  CachedKey(byte[] dek, String edek, ExecutorService encryptionExecutor, SecureRandom secureRandom,
      TenantSecurityRequest requestService, DocumentMetadata metadata) {
    if (dek == null || dek.length != 32) {
      throw new IllegalArgumentException("DEK must be exactly 32 bytes");
    }
    if (edek == null || edek.isEmpty()) {
      throw new IllegalArgumentException("EDEK must not be null or empty");
    }
    if (encryptionExecutor == null) {
      throw new IllegalArgumentException("encryptionExecutor must not be null");
    }
    if (secureRandom == null) {
      throw new IllegalArgumentException("secureRandom must not be null");
    }
    if (requestService == null) {
      throw new IllegalArgumentException("requestService must not be null");
    }
    if (metadata == null) {
      throw new IllegalArgumentException("metadata must not be null");
    }
    // Copy DEK to prevent external modification
    this.dek = Arrays.copyOf(dek, dek.length);
    this.edek = edek;
    this.encryptionExecutor = encryptionExecutor;
    this.maxDocumentsInFlight = DocumentCryptoOps.maxDocumentsInFlight(encryptionExecutor);
    this.secureRandom = secureRandom;
    this.requestService = requestService;
    this.metadata = metadata;
    this.createdAt = Instant.now();
  }

  /**
   * Get the EDEK associated with this cached key.
   *
   * @return The EDEK string
   */
  public String getEdek() {
    return edek;
  }

  /**
   * Check if this cached key has been closed.
   *
   * @return true if close() has been called
   */
  public boolean isClosed() {
    return closed.get();
  }

  /**
   * Check if this cached key has expired due to timeout.
   *
   * @return true if the timeout has elapsed since creation
   */
  public boolean isExpired() {
    return Duration.between(createdAt, Instant.now()).compareTo(TIMEOUT) > 0;
  }

  /**
   * Get the number of successful encrypt operations performed with this cached key.
   *
   * @return The encrypt operation count
   */
  public int getEncryptCount() {
    return encryptCount.get();
  }

  /**
   * Get the number of successful decrypt operations performed with this cached key.
   *
   * @return The decrypt operation count
   */
  public int getDecryptCount() {
    return decryptCount.get();
  }

  /**
   * Get the total number of successful operations (encrypts + decrypts) performed with this cached
   * key.
   *
   * @return The total operation count
   */
  public int getOperationCount() {
    return encryptCount.get() + decryptCount.get();
  }

  /**
   * Guard an operation with usability checks, DEK copy safety, and operation counting. Atomically
   * checks that the cached key is not closed and copies the DEK under a lock so that close() cannot
   * zero the DEK mid-copy. The copy is zeroed after the operation completes (success or failure).
   * The operation counts as in flight from the DEK copy until it completes, so that close() can
   * include it in the usage it reports. The returned future completes on the default async
   * executor, not on an encryption executor thread.
   *
   * @param operation The operation to perform, receiving a safe copy of the DEK
   * @param countOps Extracts the number of successful operations from the result
   * @param counter The counter to increment on success
   * @param errorCode The error code to use for closed/expired failures
   */
  private <T> CompletableFuture<T> executeAndIncrement(
      Function<byte[], CompletableFuture<T>> operation, ToIntFunction<T> countOps,
      AtomicInteger counter, TenantSecurityErrorCodes errorCode) {
    byte[] dekCopy;
    synchronized (dekLock) {
      if (closed.get()) {
        return CompletableFuture
            .failedFuture(new TscException(errorCode, "CachedKey has been closed"));
      }
      dekCopy = Arrays.copyOf(dek, dek.length);
      // Incremented under the lock so close() can't read inFlight between the closed check and here
      inFlight.incrementAndGet();
    }
    if (isExpired()) {
      zeroDek(dekCopy);
      finishOperation();
      return CompletableFuture.failedFuture(new TscException(errorCode, "CachedKey has expired"));
    }
    CompletableFuture<T> pending;
    try {
      pending = operation.apply(dekCopy);
    } catch (RuntimeException e) {
      // For example, the encryption executor rejecting work because the client was closed
      zeroDek(dekCopy);
      finishOperation();
      return CompletableFuture.failedFuture(e);
    }
    return DocumentCryptoOps.completeOnDefaultExecutor(
        pending.whenComplete((result, ex) -> zeroDek(dekCopy)).thenApply(result -> {
          counter.addAndGet(countOps.applyAsInt(result));
          return result;
        }).whenComplete((result, ex) -> finishOperation()));
  }

  /**
   * Mark an operation from executeAndIncrement finished. If close() has already run, the last
   * operation to finish reports the usage that close() left for it.
   */
  private void finishOperation() {
    if (inFlight.decrementAndGet() == 0 && closed.get()) {
      reportOperations();
    }
  }

  /**
   * Report the operation counts to the TSP, at most once and only if there were any.
   */
  private void reportOperations() {
    if (reported.compareAndSet(false, true)) {
      int encrypts = encryptCount.get();
      int decrypts = decryptCount.get();
      if (encrypts > 0 || decrypts > 0) {
        requestService.reportOperations(metadata, edek, encrypts, decrypts);
      }
    }
  }

  @Override
  public CompletableFuture<EncryptedDocument> encrypt(Map<String, byte[]> document,
      DocumentMetadata metadata) {
    return executeAndIncrement(
        dekCopy -> DocumentCryptoOps.encryptFields(DocumentCryptoOps.copyFields(document), metadata,
            dekCopy, edek, encryptionExecutor, secureRandom),
        result -> 1, encryptCount, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED);
  }

  @Override
  public CompletableFuture<StreamingResponse> encryptStream(InputStream input, OutputStream output,
      DocumentMetadata metadata) {
    return executeAndIncrement(
        dekCopy -> CompletableFuture
            .supplyAsync(
                () -> CryptoUtils
                    .encryptStreamInternal(dekCopy, metadata, input, output, secureRandom).join(),
                encryptionExecutor)
            .thenApply(v -> new StreamingResponse(edek)),
        result -> 1, encryptCount, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED);
  }

  @Override
  public CompletableFuture<BatchResult<EncryptedDocument>> encryptBatch(
      Map<String, Map<String, byte[]>> plaintextDocuments, DocumentMetadata metadata) {
    return executeAndIncrement(dekCopy -> {
      // Copied up front because the batch starts documents only as earlier ones finish
      Map<String, Map<String, byte[]>> documents = new HashMap<>(plaintextDocuments.size());
      plaintextDocuments.forEach((id, doc) -> documents.put(id, DocumentCryptoOps.copyFields(doc)));
      return DocumentCryptoOps.runBatch(documents.keySet(),
          id -> DocumentCryptoOps.encryptFields(documents.get(id), metadata, dekCopy, edek,
              encryptionExecutor, secureRandom),
          maxDocumentsInFlight, TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED);
    }, result -> result.getSuccesses().size(), encryptCount,
        TenantSecurityErrorCodes.DOCUMENT_ENCRYPT_FAILED);
  }

  private CompletableFuture<PlaintextDocument> validateEdekAndDecrypt(
      EncryptedDocument encryptedDocument, byte[] dekCopy) {
    if (!edek.equals(encryptedDocument.getEdek())) {
      return CompletableFuture.failedFuture(new TscException(
          TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED, EDEK_MISMATCH_MESSAGE));
    }
    return DocumentCryptoOps.decryptFields(
        DocumentCryptoOps.copyFields(encryptedDocument.getEncryptedFields()), dekCopy,
        encryptedDocument.getEdek(), encryptionExecutor);
  }

  @Override
  public CompletableFuture<PlaintextDocument> decrypt(EncryptedDocument encryptedDocument,
      DocumentMetadata metadata) {
    return executeAndIncrement(dekCopy -> validateEdekAndDecrypt(encryptedDocument, dekCopy),
        result -> 1, decryptCount, TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED);
  }

  @Override
  public CompletableFuture<Void> decryptStream(String edek, InputStream input, OutputStream output,
      DocumentMetadata metadata) {
    return executeAndIncrement(dekCopy -> {
      if (!this.edek.equals(edek)) {
        return CompletableFuture.<Void>failedFuture(new TscException(
            TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED, EDEK_MISMATCH_MESSAGE));
      }
      return CompletableFuture.supplyAsync(
          () -> CryptoUtils.decryptStreamInternal(dekCopy, input, output).join(),
          encryptionExecutor);
    }, result -> 1, decryptCount, TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED);
  }

  @Override
  public CompletableFuture<BatchResult<PlaintextDocument>> decryptBatch(
      Map<String, EncryptedDocument> encryptedDocuments, DocumentMetadata metadata) {
    return executeAndIncrement(dekCopy -> {
      // Copied up front because the batch starts documents only as earlier ones finish
      Map<String, Map<String, byte[]>> matchingFields = new HashMap<>();
      ConcurrentMap<String, TenantSecurityException> edekMismatches = new ConcurrentHashMap<>();

      encryptedDocuments.forEach((id, encDoc) -> {
        if (!edek.equals(encDoc.getEdek())) {
          edekMismatches.put(id, new TscException(TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED,
              EDEK_MISMATCH_MESSAGE));
        } else {
          matchingFields.put(id, DocumentCryptoOps.copyFields(encDoc.getEncryptedFields()));
        }
      });

      return DocumentCryptoOps.runBatch(matchingFields.keySet(),
          id -> DocumentCryptoOps.decryptFields(matchingFields.get(id), dekCopy, edek,
              encryptionExecutor),
          maxDocumentsInFlight, TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED)
          .thenApply(result -> {
            ConcurrentMap<String, TenantSecurityException> allFailures =
                new ConcurrentHashMap<>(result.getFailures());
            allFailures.putAll(edekMismatches);
            return new BatchResult<>(result.getSuccesses(), allFailures);
          });
    }, result -> result.getSuccesses().size(), decryptCount,
        TenantSecurityErrorCodes.DOCUMENT_DECRYPT_FAILED);
  }

  /**
   * Securely zero the DEK bytes, report operations to the TSP, and mark this cached key as closed.
   * After calling close(), new encrypt and decrypt operations will fail. Operations already in
   * progress still finish, and the report to the TSP waits until the last of them has, so that it
   * includes them.
   *
   * <p>
   * This method is idempotent - calling it multiple times has no additional effect.
   */
  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      synchronized (dekLock) {
        zeroDek(dek);
      }
      if (inFlight.get() == 0) {
        reportOperations();
      }
    }
  }

  /**
   * Zero a DEK byte array using opaque stores to prevent the JIT from eliminating the writes as
   * dead stores. VarHandle.setOpaque is the lightest memory ordering mode that guarantees the
   * writes actually happen per the Java Memory Model spec.
   */
  private static final VarHandle BYTE_ARRAY = MethodHandles.arrayElementVarHandle(byte[].class);

  static void zeroDek(byte[] dek) {
    for (int i = 0; i < dek.length; i++) {
      BYTE_ARRAY.setOpaque(dek, i, (byte) 0);
    }
  }
}
