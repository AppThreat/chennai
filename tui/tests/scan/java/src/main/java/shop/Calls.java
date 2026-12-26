package shop;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Random;
import javax.crypto.Cipher;
import javax.net.ssl.HttpsURLConnection;

/** Weak values that get to a call through a name, and values that only look weak. */
class Calls {
    static final String OLD = "DES/CBC/PKCS5Padding";

    Cipher old() throws Exception {
        return Cipher.getInstance(OLD); // scan: weak-cipher
    }

    Cipher wrap() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPPadding");
    }

    void trustAll(HttpsURLConnection connection) {
        connection.setHostnameVerifier((host, session) -> true); // scan: certificate-check-off
    }

    byte[] digest(String password) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(password.getBytes()); // scan: weak-password-hash
    }

    int code() {
        Random random = new Random();
        int otp = random.nextInt(10000); // scan: predictable-secret
        return otp;
    }

    int strongCode() {
        Random random = new SecureRandom();
        int otp = random.nextInt(10000);
        return otp;
    }
}
