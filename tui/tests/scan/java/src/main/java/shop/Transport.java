package shop;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.net.ssl.SSLContext;

public class Transport {
    public SSLContext old() throws Exception {
        return SSLContext.getInstance("TLSv1"); // scan: old-tls-version
    }

    public SSLContext current() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    public KeyPair shortKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024); // scan: short-key
        return generator.generateKeyPair();
    }
}
