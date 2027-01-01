// The bc-java side of tests/pkcs12/pkcs12_bc_java.rs: PKCS #12 key stores, in both directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar Pkcs12Interop.java read <pfx hex> <password>
//       loads the key store and, for each key entry, verifies the certificate with its own
//       key and a signature the private key makes; prints "KEY <alias> <algorithm>".
//   java -cp ... Pkcs12Interop.java list <pfx hex> <password> <BC|JDK>
//       loads the key store with the BC provider's PKCS12 or the JDK's own and prints
//       "KEY <alias>" or "CERT <alias>" for each entry.
//   java -cp ... Pkcs12Interop.java write <type> <password> [ber]
//       makes an ML-DSA-65 key and certificate, stores them in a key store of the BC type
//       named, in DER or as the provider writes by default, and prints the store, the key's PKCS #8 encoding and the certificate,
//       each as a line of hex.

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jcajce.PKCS12StoreParameter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.encoders.Hex;

public class Pkcs12Interop
{
    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("read"))
        {
            read(Hex.decode(args[1]), args[2].toCharArray());
        }
        else if (args[0].equals("list"))
        {
            list(Hex.decode(args[1]), args[2].toCharArray(), args[3]);
        }
        else
        {
            write(args[1], args[2].toCharArray(), args.length < 4);
        }
    }

    private static void list(byte[] pfx, char[] password, String provider)
        throws Exception
    {
        // The JDK's own PKCS12 key store is the one of the highest preference: BC was added last.
        KeyStore store = provider.equals("BC") ? KeyStore.getInstance("PKCS12", "BC") : KeyStore.getInstance("PKCS12");
        if (provider.equals("BC") != store.getProvider().getName().equals("BC"))
        {
            throw new IllegalStateException("the key store is " + store.getProvider().getName() + "'s");
        }
        store.load(new ByteArrayInputStream(pfx), password);
        for (String alias : Collections.list(store.aliases()))
        {
            System.out.println((store.isKeyEntry(alias) ? "KEY " : "CERT ") + alias);
        }
    }

    private static void read(byte[] pfx, char[] password)
        throws Exception
    {
        KeyStore store = KeyStore.getInstance("PKCS12", "BC");
        store.load(new ByteArrayInputStream(pfx), password);
        for (String alias : Collections.list(store.aliases()))
        {
            if (!store.isKeyEntry(alias))
            {
                continue;
            }
            Key key = store.getKey(alias, null);
            X509Certificate cert = (X509Certificate)store.getCertificate(alias);
            cert.verify(cert.getPublicKey(), "BC");
            Signature signer = Signature.getInstance(cert.getSigAlgName(), "BC");
            signer.initSign((PrivateKey)key);
            signer.update(pfx);
            byte[] signature = signer.sign();
            Signature verifier = Signature.getInstance(cert.getSigAlgName(), "BC");
            verifier.initVerify(cert.getPublicKey());
            verifier.update(pfx);
            if (!verifier.verify(signature))
            {
                throw new IllegalStateException("the key is not the certificate's");
            }
            System.out.println("KEY " + alias + " " + key.getAlgorithm());
        }
    }

    private static void write(String type, char[] password, boolean der)
        throws Exception
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA-65", "BC");
        KeyPair pair = generator.generateKeyPair();
        X500Name name = new X500Name("CN=bc-java signer");
        Date from = new Date(System.currentTimeMillis() - 1000L);
        Date to = new Date(System.currentTimeMillis() + 3600L * 1000L);
        X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(
            new JcaX509v3CertificateBuilder(name, BigInteger.ONE, from, to, name, pair.getPublic())
                .build(new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(pair.getPrivate())));

        KeyStore store = KeyStore.getInstance(type, "BC");
        store.load(null, null);
        store.setKeyEntry("bc key", pair.getPrivate(), null, new Certificate[]{cert});
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // The provider's default is BER with indefinite lengths.
        store.store(new PKCS12StoreParameter(out, password, der));
        System.out.println(Hex.toHexString(out.toByteArray()));
        System.out.println(Hex.toHexString(pair.getPrivate().getEncoded()));
        System.out.println(Hex.toHexString(cert.getEncoded()));
    }
}
