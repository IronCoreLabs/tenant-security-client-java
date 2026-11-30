package com.ironcorelabs.tenantsecurity.kms.v1;

/**
 * Settings shared by the integration test groups. The defaults describe the demo TSP whose config
 * ships in benchmarks/demo-tsp.conf, so the tests run against it with nothing set. Every value can
 * be overridden from the environment, which is how CI points the same tests at the dev TSP and how
 * test-suites/local-dev-cluster.env points them at a local dev cluster.
 *
 * <p>
 * The examples under examples/ carry their own copies of these and don't read this class.
 */
public final class TestSettings {
  public static String TSP_ADDRESS = "http://localhost";
  public static String TSP_PORT = ":7777";

  public static final String TENANT_ID = env("TENANT_ID", "tenant-gcp");

  /** Rekey target, so it has to be a different tenant than {@link #TENANT_ID}. */
  public static final String NEW_TENANT_ID = env("NEW_TENANT_ID", "tenant-aws");

  public static final String API_KEY = env("API_KEY", "0WUaXesNgbTAuLwn");

  /** Where the tenant's deterministic secret is assigned, not a secret itself. */
  public static final String SECRET_PATH = env("SECRET_PATH", "secret_path");

  /** Treats an empty variable as unset, which a half-filled env file otherwise turns into "". */
  private static String env(String name, String fallback) {
    String value = System.getenv(name);
    return value == null || value.isEmpty() ? fallback : value;
  }

  private TestSettings() {}
}
