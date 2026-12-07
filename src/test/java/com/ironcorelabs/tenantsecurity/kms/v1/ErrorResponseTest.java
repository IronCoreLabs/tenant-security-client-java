package com.ironcorelabs.tenantsecurity.kms.v1;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.KmsException;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.SecurityEventException;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TenantSecurityException;
import com.ironcorelabs.tenantsecurity.kms.v1.exception.TspServiceException;

@Test(groups = {"unit"})
public class ErrorResponseTest {
  private static final String STATIC_MSG = "static message";
  private static final int STATIC_HTTP_CODE = 42;

  /**
   * Every code the Tenant Security Proxy can send, with the exception each one has to come back as.
   * Listed by hand so that a change to the ranges in {@link ErrorResponse} fails here.
   */
  @DataProvider(name = "tspErrorCodes")
  public Object[][] tspErrorCodes() {
    List<TenantSecurityErrorCodes> tspServiceCodes =
        Arrays.asList(TenantSecurityErrorCodes.UNABLE_TO_MAKE_REQUEST,
            TenantSecurityErrorCodes.UNKNOWN_ERROR, TenantSecurityErrorCodes.UNAUTHORIZED_REQUEST,
            TenantSecurityErrorCodes.INVALID_REQUEST_BODY);
    List<TenantSecurityErrorCodes> kmsCodes = Arrays.asList(
        TenantSecurityErrorCodes.NO_PRIMARY_KMS_CONFIGURATION,
        TenantSecurityErrorCodes.UNKNOWN_TENANT_OR_NO_ACTIVE_KMS_CONFIGURATIONS,
        TenantSecurityErrorCodes.KMS_CONFIGURATION_DISABLED,
        TenantSecurityErrorCodes.INVALID_PROVIDED_EDEK, TenantSecurityErrorCodes.KMS_WRAP_FAILED,
        TenantSecurityErrorCodes.KMS_UNWRAP_FAILED,
        TenantSecurityErrorCodes.KMS_AUTHORIZATION_FAILED,
        TenantSecurityErrorCodes.KMS_CONFIGURATION_INVALID,
        TenantSecurityErrorCodes.KMS_UNREACHABLE, TenantSecurityErrorCodes.KMS_THROTTLED,
        TenantSecurityErrorCodes.KMS_ACCOUNT_ISSUE, TenantSecurityErrorCodes.UNPROCESSABLE_REQUEST,
        TenantSecurityErrorCodes.KMS_ROLE_ASSUMPTION_MISCONFIGURED);
    List<TenantSecurityErrorCodes> securityEventCodes =
        Arrays.asList(TenantSecurityErrorCodes.SECURITY_EVENT_REJECTED);

    return Stream
        .of(expected(tspServiceCodes, TspServiceException.class),
            expected(kmsCodes, KmsException.class),
            expected(securityEventCodes, SecurityEventException.class))
        .flatMap(rows -> rows).toArray(Object[][]::new);
  }

  private static Stream<Object[]> expected(List<TenantSecurityErrorCodes> codes,
      Class<? extends TenantSecurityException> exceptionClass) {
    return codes.stream().map(code -> new Object[] {code, exceptionClass});
  }

  @Test(dataProvider = "tspErrorCodes")
  public void exceptionFromErrorResponse(TenantSecurityErrorCodes code,
      Class<? extends TenantSecurityException> exceptionClass) {
    TenantSecurityException exception =
        new ErrorResponse(code.getCode(), STATIC_MSG).toTenantSecurityException(STATIC_HTTP_CODE);

    assertTrue(exceptionClass.isInstance(exception), "expected " + exceptionClass.getSimpleName()
        + " for code " + code.getCode() + ", got " + exception.getClass().getSimpleName());
    assertEquals(exception.getErrorCode(), code);
    assertEquals(exception.getHttpResponseCode(), STATIC_HTTP_CODE);
    assertEquals(exception.getMessage(), STATIC_MSG);
  }

  /** Makes adding a code to the enum without adding it above a failure. */
  public void everyTspCodeIsCovered() throws Exception {
    Set<TenantSecurityErrorCodes> covered = Arrays.stream(tspErrorCodes())
        .map(row -> (TenantSecurityErrorCodes) row[0]).collect(Collectors.toSet());
    Set<TenantSecurityErrorCodes> fromTsp = Arrays.stream(TenantSecurityErrorCodes.values())
        .filter(code -> code.getCode() < 400).collect(Collectors.toSet());

    assertEquals(covered, fromTsp);
  }

  public void unrecognizedCodeLosesTheTspMessage() throws Exception {
    TenantSecurityException exception =
        new ErrorResponse(999, STATIC_MSG).toTenantSecurityException(STATIC_HTTP_CODE);

    assertTrue(exception instanceof TspServiceException);
    assertEquals(exception.getErrorCode(), TenantSecurityErrorCodes.UNKNOWN_ERROR);
    assertEquals(exception.getHttpResponseCode(), STATIC_HTTP_CODE);
    assertEquals(exception.getMessage(), "TSP status code outside of recognized range");
  }
}
