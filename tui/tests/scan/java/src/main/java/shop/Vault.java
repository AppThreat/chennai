package shop;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class Vault {
    public Cipher seal(SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // scan: weak-cipher
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    public Cipher sealWithCheck(SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    public byte[] checksum(byte[] body) throws Exception {
        return MessageDigest.getInstance("MD5").digest(body);
    }
}
