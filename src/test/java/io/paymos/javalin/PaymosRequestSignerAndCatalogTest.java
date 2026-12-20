package io.paymos.javalin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

final class PaymosRequestSignerAndCatalogTest {

    @Test
    void apiOriginIsLockedToSingleHostWithExplicitLoopbackOptInOnly() {
        assertEquals("https://api.paymos.io", PaymosCheckoutUrlValidator.validateApiOrigin("https://api.paymos.io"));
        assertEquals("https://api.paymos.io", PaymosCheckoutUrlValidator.validateApiOrigin("https://api.paymos.io/"));
        assertTrue(PaymosCheckoutUrlValidator.isPaymosApiOrigin("https://api.paymos.io"));

        // Loopback refused unless allowInsecureLoopback == true
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrlValidator.validateApiBaseUrl("http://127.0.0.1:8080", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrlValidator.validateApiBaseUrl("http://localhost:8080", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrlValidator.validateApiBaseUrl("http://[::1]:8080", false));

        // Explicit loopback opt-in allowed
        assertEquals("http://127.0.0.1:8080",
                PaymosCheckoutUrlValidator.validateApiBaseUrl("http://127.0.0.1:8080/", true));
        assertEquals("http://localhost:9000",
                PaymosCheckoutUrlValidator.validateApiBaseUrl("http://localhost:9000", true));
        assertEquals("http://[::1]:9000",
                PaymosCheckoutUrlValidator.validateApiBaseUrl("http://[::1]:9000", true));

        // Non-loopback hosts always refused even with allowInsecureLoopback == true
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrlValidator.validateApiBaseUrl("https://evil.example.com", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrlValidator.validateApiBaseUrl("http://api.paymos.io", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrlValidator.validateApiBaseUrl("https://api.paymos.io.evil.com", true));
    }

    @Test
    void sixPassRouteRoleAndEnvironmentValidationEnforcesAllPolicies() {
        long ts = 1_700_000_000L;
        String pkTest = "pk_test_demo";
        String skTest = "sk_test_demo";
        String rkTest = "rk_test_demo";
        String pkLive = "pk_live_" + "demo";
        String skLive = "sk_live_" + "demo";
        String rkLive = "rk_live_" + "demo";

        // Valid role/env combinations succeed
        PaymosRequestSigner.SignedRequest inv = PaymosRequestSigner.signRequest(
                pkTest, skTest, "GET", "/v1/invoices", Map.of(), "", ts);
        assertTrue(inv.toString().contains(PaymosRedactor.REDACTED));
        assertFalse(inv.toString().contains(skTest));

        PaymosRequestSigner.signRequest(rkTest, skTest, "GET", "/v1/balances", Map.of(), "", ts);
        PaymosRequestSigner.signRequest(rkTest, skTest, "GET", "/v1/sandbox/balances", Map.of(), "", ts);
        PaymosRequestSigner.signRequest(rkTest, skTest, "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", Map.of(), "", ts);
        PaymosRequestSigner.signRequest(pkTest, skTest, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "", ts);
        PaymosRequestSigner.signRequest(pkLive, skLive, "GET", "/v1/invoices", Map.of(), "", ts);
        PaymosRequestSigner.signRequest(rkLive, skLive, "GET", "/v1/balances", Map.of(), "", ts);

        // /v1/time* refused (raw and multi-pass percent encoded)
        assertTrue(PaymosRequestSigner.isUnsignedRoute("/v1/time"));
        assertTrue(PaymosRequestSigner.isUnsignedRoute("/%761/time"));
        assertTrue(PaymosRequestSigner.isUnsignedRoute("/%25761/time"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "GET", "/v1/time", Map.of(), "", ts));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "GET", "/%761/time", Map.of(), "", ts));

        // Matrix params ';' refused (raw and percent encoded)
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "GET", "/v1/invoices;a=1", Map.of(), "", ts));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "GET", "/v1/invoices%3ba=1", Map.of(), "", ts));

        // Widget keys wgt_* refused
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest("wgt_public123", skTest, "GET", "/v1/invoices", Map.of(), "", ts));

        // Live/test mismatch refused
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkLive, skTest, "GET", "/v1/invoices", Map.of(), "", ts));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skLive, "GET", "/v1/invoices", Map.of(), "", ts));

        // Live key on /v1/sandbox/* refused
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkLive, skLive, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "", ts));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(rkLive, skLive, "GET", "/v1/sandbox/balances", Map.of(), "", ts));

        // Role mismatches refused (/v1/sandbox/balances requires rk_test_*, NOT pk_test_*)
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "GET", "/v1/sandbox/balances", Map.of(), "", ts));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "GET", "/v1/balances", Map.of(), "", ts));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(rkTest, skTest, "GET", "/v1/invoices", Map.of(), "", ts));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "POST", "/v1/sandbox/unknown-op", Map.of(), "", ts));

        // Active secret embedded in query refused
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.signRequest(pkTest, skTest, "GET", "/v1/invoices", Map.of("q", skTest), "", ts));
    }

    @Test
    void hostedCheckoutUrlAllowlistValidatesExactCanonicalOriginsAndSafeIds() {
        assertTrue(PaymosCheckoutUrlValidator.isValidCheckoutUrl("https://checkout.paymos.io/invoice/inv_123"));
        assertTrue(PaymosCheckoutUrlValidator.isValidCheckoutUrl("https://pay.paymos.io/i/inv_orders_live_1"));
        assertTrue(PaymosCheckoutUrlValidator.isValidCheckoutUrl("https://checkout.paymos.io/invoice/task_live_1"));
        assertTrue(PaymosCheckoutUrlValidator.isValidCheckoutUrl("https://pay.paymos.io/i/orders_live_1"));
        assertEquals("https://checkout.paymos.io/invoice/inv_99",
                PaymosCheckoutUrlValidator.buildCheckoutUrl("inv_99", false));
        assertEquals("https://pay.paymos.io/i/inv_99",
                PaymosCheckoutUrlValidator.buildCheckoutUrl("inv_99", true));

        List<String> rejected = List.of(
                "http://checkout.paymos.io/invoice/inv_123",
                PaymosCatalog.HOMEPAGE_URL + "/pay/inv_123",
                PaymosCatalog.HOMEPAGE_URL + "/i/inv_123",
                "https://checkout.paymos.io:443/invoice/inv_123",
                "https://checkout.paymos.io/invoice/inv_123?foo=bar",
                "https://checkout.paymos.io/invoice/inv_123#frag",
                "https://checkout.paymos.io/invoice/inv_%31",
                "https://checkout.paymos.io/invoice/sk_test_123",
                "https://evil.example.com/invoice/inv_123",
                "https://user@checkout.paymos.io/invoice/inv_123"
        );
        for (String bad : rejected) {
            assertFalse(PaymosCheckoutUrlValidator.isValidCheckoutUrl(bad), "Should reject: " + bad);
        }
    }

    @Test
    void canonicalCatalogHasExactAssetsNetworksFiatsStatusesAndEvents() {
        // 4 stablecoins separate from gold-backed XAUT
        assertEquals(List.of("USDT", "USDC", "USD1", "DAI"), PaymosCatalog.STABLECOINS);
        assertEquals(List.of("XAUT"), PaymosCatalog.GOLD_BACKED_ASSETS);
        assertEquals(5, PaymosCatalog.SUPPORTED_ASSETS.size());
        assertTrue(PaymosCatalog.isStablecoin("USDT"));
        assertFalse(PaymosCatalog.isStablecoin("XAUT"));
        assertTrue(PaymosCatalog.isGoldBackedAsset("XAUT"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USDT"));
        assertEquals(6, PaymosCatalog.getCurrencyDecimals("XAUT"));

        // 13 deposit networks vs 11 withdrawal networks (NEAR and SUI deposit-only)
        assertEquals(13, PaymosCatalog.DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosCatalog.WITHDRAWAL_NETWORKS.size());
        assertEquals(11, PaymosCatalog.PAYMENT_CHANNEL_NETWORKS.size());
        assertEquals(List.of("NEAR", "SUI"), PaymosCatalog.DEPOSIT_ONLY_NETWORKS);
        assertTrue(PaymosCatalog.isDepositNetwork("NEAR"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("NEAR"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("SUI"));
        assertTrue(PaymosCatalog.isWithdrawalNetwork("TON"));
        assertTrue(PaymosCatalog.isWithdrawalNetwork("PLASMA"));

        // 45 fiats (4 zero-decimal, 2 three-decimal, 39 two-decimal)
        assertEquals(45, PaymosCatalog.FIAT_CURRENCIES.size());
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("JPY"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("KRW"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("VND"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("CLP"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("BHD"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("KWD"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USD"));
        assertEquals("10.00 USD", PaymosCatalog.formatInvoiceAmount("10", "usd"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("10.5", "JPY"));

        // 9 invoice statuses and 18 webhook events
        assertEquals(9, PaymosCatalog.InvoiceStatus.values().length);
        assertEquals(18, PaymosCatalog.WebhookEventType.values().length);
        assertEquals(18, PaymosCatalog.WEBHOOK_EVENTS.size());
        assertEquals(Optional.of(PaymosCatalog.InvoiceStatus.PAID_OVER),
                PaymosCatalog.InvoiceStatus.fromWireValue("paid_over"));
        assertTrue(PaymosCatalog.isWebhookEventType("payment_channel.deposit.confirmed"));
        assertFalse(PaymosCatalog.isWebhookEventType("invoice.unknown"));
    }
}
