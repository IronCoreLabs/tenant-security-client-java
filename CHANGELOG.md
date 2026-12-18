# Changelog

## v8.1.4

- Fix document encrypt and decrypt blocking common pool threads while waiting on the AES threadpool, which under load could fail documents with `RejectedExecutionException: Thread limit exceeded replacing blocked worker`. This also fixes `encrypt(PlaintextDocument, ...)` hanging when `aesThreadSize` or more calls ran at once.
- Futures returned by encrypt and decrypt operations now complete off the AES threadpool. `CachedKey` operations no longer complete on the calling thread.
- `CachedKey.close()` now includes operations still in progress in the usage it reports.
- Fix `CachedKey` operations throwing instead of returning a failed future after their client was closed.

## v8.1.3

- Add `TenantSecurityErrorCodes.KMS_ROLE_ASSUMPTION_MISCONFIGURED` (212), which TSP 6.1.0 returns when a tenant's IAM role configuration fails a check before the TSP assumes the role.
- Add `TenantSecurityErrorCodes.UNPROCESSABLE_REQUEST` (211), which the TSP has been able to return for a while.
- Update protobuf-java and protoc to 4.36.2, and the build plugins to their current releases.
- Tests are now selected by group instead of by TestNG suite XML, since surefire 3.6 runs TestNG on the JUnit Platform and no longer reads suite XMLs. `mvn -Dsuite=test-suites/test-unit test` becomes `mvn test`, and the other combinations are `-Dgroups=unit,local-integration` and friends. The scripts in `test-suites/` are unchanged from the outside.

## v8.1.2

- Update the Google Cloud libraries BOM to 26.94.0.
- Update protobuf-java to 3.25.9, TestNG to 7.12.0, and siv-mode to 1.6.1.

## v8.1.1

- Fix issue where encrypt could fail if using FIPS bouncy castle jars.

## v8.1.0

- Add `CachedKey`, which fetches then holds a cached DEK (Document Encryption Key) for repeated encrypt and decrypt operations without making additional TSP wrap/unwrap calls.
  This is useful for many cryptographic operations using the same key in quick succession, such as inside a database transaction. Note that this key automatically expires after a short period of time.
- Add `connectTimeoutMs` to the `TenantSecurityClient.Builder` to allow setting the connect timeout separately from the request timeout.

## v8.0.1

- Java 17 is now the minimum supported version.
- We’ve removed the direct constructors for `TenantSecurityClient` and replaced them with a builder-based API. The static TenantSecurityClient.create method is still provided for convenience.
- TenantSecurityClient now enforces HTTPS connections to the TSP by default. You can opt out of this restriction using the new `TenantSecurityClient.Builder`, using `allowInsecureHttp(true)`. This should only be done in the case of testing.

## v8.0.0

- Accidental release. Incomplete. Use 8.0.1 instead.

## v7.2.3

- No code change, changed publishing to new sonatype.

## v7.2.2

- Fix issues with shaded jar.

## v7.2.1

- Update dependencies to fix CVEs.

## v7.2.0

- Support TSP error code for KMS_ACCOUNT_ISSUE.

### Compatibility

KMS_ACCOUNT_ISSUE requires TSP 4.13.0+. If using TSC < 7.2.0 and TSP >= 4.13.0, these errors will come through as UNKNOWN_ERROR.

## v7.1.0

- Send TSC language/version as headers on requests to the TSP. This will allow the TSP to report TSC versions along with its [metrics](https://ironcorelabs.com/docs/saas-shield/tenant-security-proxy/deployment/#metrics).

## v7.0.0

- Encryption now throws a `TscException` when trying to encrypt a document that has already been IronCore encrypted.
  - If you have a use case for double-encrypting a document, please open an issue explaining and we can work on accommodating you.
- Crypto exceptions occurring during batch operations will no longer fail the whole operation, but instead be added to the resulting failure list.

## v6.0.0

- Added `DeterministicTenantSecurityClient` supporting deterministic encryption/decryption operations.
- Changed minimum supported Java version to 11.
- Removed deprecated `TenantSecurityClient.rekeyDocument` method.
- Added `TscException` for exceptions originating from the TSC.

### Compatibility

Deterministic encryption functionality requires TSP 4.11.1+.

## v4.2.0

- Added `KmsException` for `KmsThrottled`.

### Compatibility

This new error code will only be returned by TSP 4.4.1+.

## v4.1.0

- Added `TenantSecurityClient.rekeyEdek` method
- Deprecated `TenantSecurityClient.rekeyDocument` method

## v4.0.1

- Remove javax.annotation from the shaded jar.

## v4.0.0

- Shade google-http-client and all related jars to increase compatibility with conflicting versions.
- No public api changes, but bumping major version since we've changed the contents of our jar significantly.

## v3.1.1

- No public api changes. Internal change to increase compatibility with 1.20 google-http-client.

## v3.1.0

- Added `TenantSecurityClient.rekeyDocument` method and supporting `RekeyedDocumentKey` type

## v3.0.1

- Renamed some security events for better consistency

## v3.0.0

- Added `TenantSecurityClient.logSecurityEvent` method and supporting `SecurityEvent` and `EventMetadata` types
- Standardized `EventMetadata` and `DocumentMetadata` to similar interfaces with the TSP
- Introduced an exception hierarchy based on TSP error codes. `TenantSecurityKMSException` renamed to `TenantSecurityException` and
  `KmsException`, `SecurityEventException`, and `TspServiceException` are subclasses.
- Renamed `TenantSecurityKMSClient` to `TenantSecurityClient`
- Removed deprecated list based batch methods

### Compatibility

This version of the Tenant Security Java Client will only work with version `3.0.0+` of the Tenant Security Proxy container.

## v2.0.3

- Use connection pooling for better performance and safer scaling in high-load environments.
- Bumped versions of HTTP libs

## v2.0.2

- Added a `timeout` option to the `TenantSecurityKMSClient` this timeout is applied to the connection negotiation _and_ the read from the TSP, so the worst case of a very unstable connection is 2x the `timeout` value.

## v2.0.1

- Fixed displayed URL in error message when TSP unwrap endpoint cannot be reached.

## v2.0.0

- Deprecated the list based versions of `TenantSecurityKMSClient.decryptBatch` and `TenantSecurityKMSClient.encryptBatch` in favor of a Map based interface that allows for partial failure.

### Compatibility

This version of the Tenant Security Java Client will only work with version `>= 2.0.0 < 4.0.0` of the Tenant Security Proxy container due to a deprecated interface. `TSP v3` supports both the old and new interfaces and can be used to migrate TSCs if necessary.

## v1.2.2

- Deprecated `TenantSecurityKMSException.getErrorMessage` in favor of `getMessage` to make the full error message more accessible.
- All `TenantSecurityKMSException` constructors accept/set an `Exception.cause` if possible.

## v1.2.1

- Added an error message to the `TenantSecurityKMSException` error that occurs when requests to the Tenant Security Proxy could not be made. This error message will include the URL that was attempted to be reached and the error text from the original exception that occurred. The error code associated with this error will be `UNABLE_TO_MAKE_REQUEST`.

## v1.2.0

- Added additional error codes to the `TenantSecurityKMSErrorCodes` enum for errors specific to failures when interacting with the tenants KMS. These errors will help differentiate between KMS errors that were caused by network outages, credential errors, etc so that the appropriate error can be communicated to the calling client.
  - `KMS_AUTHORIZATION_FAILED`: Requests to the tenants KMS failed because the credentials provided in their config failed to authenticate against their KMS. This could be because the credentials were setup incorrectly or because they have been revoked/removed.
  - `KMS_CONFIGURATION_INVALID`: Requests to the tenants KMS failed because the KMS key configuration was invalid or the permissions for the key that is being wrapped/unwrapped have been revoked/removed. This could be because the key configuration was setup incorrectly or because the key has been revoked/removed.
  - `KMS_UNREACHABLE`: Requests to the tenants KMS failed because the KMS API wasn't reachable. This could be because of a temporary network outage or service down situation. The Tenant Security Proxy will automatically perform a single retry for the request if this error occurs.
  - The existing `KMS_WRAP_FAILED`/`KMS_UNWRAP_FAILED` error codes will now only occur when the request to the tenants KMS was successful but did not return the expected response.
- The `TenantSecurityKMSException` class now also contains the error message returned from Tenant Security Proxy and can be retrieved by calling `ex.getErrorMessage()`. This message will have additional context for the error that occurred within the Tenant Security Proxy and will be specific to the KMS type being used. This message should be very helpful in logs to determine why requests are failing to the tenants KMS.

## v1.1.1

- Fixed a bug where the user agent header send on requests to the Tenant Security Proxy would grow unbounded and eventually cause HTTP 413 errors.

## v1.1.0

- Added support for Java8 compatibility.

### Compatibility

This version of the Tenant Security Java Client will only work with version `>= 1.2.0 < 4.0.0` of the Tenant Security Proxy container due to a deprecated interface. `TSP v3` supports both the old and new interfaces and can be used to migrate TSCs if necessary.

## v1.0.0

### Compatibility

This version of the Tenant Security Java Client will only work with version `>= 1.2.0 < 4.0.0` of the Tenant Security Proxy container due to a deprecated interface. `TSP v3` supports both the old and new interfaces and can be used to migrate TSCs if necessary.
