package com.elmpay.gateway;

import com.elmpay.payment.checkout.PaymentLinkSigner;
import java.util.Map;

final class VaultPaymentLinkSigner implements PaymentLinkSigner {
    static final String PREFIX = "ELMPAY_VAULT_LINK_";
    private final VaultTransitSigning transit;

    VaultPaymentLinkSigner(Map<String, String> environment) {
        transit = new VaultTransitSigning(environment, PREFIX, VaultTransitSigning.Algorithm.PAYMENT_LINK);
    }

    @Override
    public Signature sign(byte[] canonicalPayload) {
        var signature = transit.sign(canonicalPayload);
        return new Signature(signature.keyVersion(), signature.value());
    }

    @Override
    public Signature signWithVersion(String keyVersion, byte[] canonicalPayload) {
        var signature = transit.signWithVersion(keyVersion, canonicalPayload);
        return new Signature(signature.keyVersion(), signature.value());
    }

    @Override
    public String activeKeyVersion() {
        return transit.activeKeyVersion();
    }

    @Override
    public boolean verify(String keyVersion, byte[] canonicalPayload, String signature) {
        return transit.verify(keyVersion, canonicalPayload, signature);
    }

    @Override
    public boolean ready() {
        return transit.ready();
    }
}
