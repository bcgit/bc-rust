// How the bc-java fixtures of tests/sm2_data, which tests/algorithms/sm2.rs reads, were made (bc-java
// 1.88-SNAPSHOT).
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar Sm2Interop.java <directory>
//       writes bcjava_cert.der, a self-signed SM2 certificate (SM3WITHSM2, the default
//       identifier); bcjava_key.p8.der, its key; and bcjava_message.sig, the key's
//       signature over "the message bc-java signed" under the identifier
//       "TLSv1.3+GM+Cipher+Suite".

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.spec.SM2ParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

public class Sm2Interop
{
    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        Path dir = Path.of(args[0]);

        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "BC");
        generator.initialize(new ECGenParameterSpec("sm2p256v1"));
        KeyPair pair = generator.generateKeyPair();

        X500Name name = new X500Name("CN=SM2 bc-java");
        long day = 24L * 60 * 60 * 1000;
        byte[] certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
            new Date(System.currentTimeMillis() - day), new Date(System.currentTimeMillis() + 36500 * day),
            name, pair.getPublic())
            .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
            .build(new JcaContentSignerBuilder("SM3WITHSM2").setProvider("BC").build(pair.getPrivate()))
            .getEncoded();

        Signature signer = Signature.getInstance("SM3WITHSM2", "BC");
        signer.setParameter(new SM2ParameterSpec("TLSv1.3+GM+Cipher+Suite".getBytes("US-ASCII")));
        signer.initSign(pair.getPrivate());
        signer.update("the message bc-java signed".getBytes("US-ASCII"));

        Files.write(dir.resolve("bcjava_cert.der"), certificate);
        Files.write(dir.resolve("bcjava_key.p8.der"), pair.getPrivate().getEncoded());
        Files.write(dir.resolve("bcjava_message.sig"), signer.sign());
    }
}
