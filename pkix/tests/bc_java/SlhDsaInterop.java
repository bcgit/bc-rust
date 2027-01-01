// The bc-java side of tests/algorithms/slhdsa_bc_java.rs: SLH-DSA keys, certificates and signed-data,
// in both directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar SlhDsaInterop.java verify
//           <certificate DER hex> <message hex> <PrivateKeyInfo DER hex>
//       verifies the self-signed certificate and the message's one signer with it, reads
//       the private key, and prints "valid", the signer's digest algorithm and the hex of
//       a signature by the private key over "signed by bc-java".
//   java -cp ... SlhDsaInterop.java make <algorithm name, such as SLH-DSA-SHA2-128F>
//       prints the hex of a new self-signed certificate, of a message over "signed by
//       bc-java" signed with its key, and of the key's PrivateKeyInfo.

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Collections;
import java.util.Date;

import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

public class SlhDsaInterop
{
    private static final String BC = "BC";

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("verify"))
        {
            verify(args);
        }
        else
        {
            make(args[1]);
        }
    }

    private static void verify(String[] args)
        throws Exception
    {
        X509Certificate certificate = (X509Certificate)CertificateFactory.getInstance("X.509", BC)
            .generateCertificate(new ByteArrayInputStream(Hex.decode(args[1])));
        certificate.verify(certificate.getPublicKey(), BC);
        CMSSignedData signedData = new CMSSignedData(Hex.decode(args[2]));
        SignerInformation signer = signedData.getSignerInfos().getSigners().iterator().next();
        if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(certificate)))
        {
            throw new IllegalStateException("the signature does not verify");
        }
        String algorithm = certificate.getPublicKey().getAlgorithm();
        PrivateKey key = KeyFactory.getInstance(algorithm, BC)
            .generatePrivate(new PKCS8EncodedKeySpec(Hex.decode(args[3])));
        Signature signature = Signature.getInstance(algorithm, BC);
        signature.initSign(key);
        signature.update("signed by bc-java".getBytes("UTF-8"));
        System.out.println("valid");
        System.out.println("digest=" + signer.getDigestAlgOID());
        System.out.println(Hex.toHexString(signature.sign()));
    }

    private static void make(String algorithm)
        throws Exception
    {
        KeyPair pair = KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
        X500Principal name = new X500Principal("CN=bc-java SLH-DSA signer");
        long now = System.currentTimeMillis();
        X509Certificate certificate = new JcaX509CertificateConverter().setProvider(BC).getCertificate(
            new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(7), new Date(now - 60000L),
                new Date(now + 86400000L), name, pair.getPublic())
                .build(new JcaContentSignerBuilder(algorithm).setProvider(BC).build(pair.getPrivate())));

        ContentSigner signer = new JcaContentSignerBuilder(algorithm).setProvider(BC).build(pair.getPrivate());
        CMSSignedDataGenerator messages = new CMSSignedDataGenerator();
        messages.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
            new JcaDigestCalculatorProviderBuilder().setProvider(BC).build()).build(signer, certificate));
        messages.addCertificates(new JcaCertStore(Collections.singletonList(certificate)));
        CMSSignedData signedData =
            messages.generate(new CMSProcessableByteArray("signed by bc-java".getBytes("UTF-8")), true);
        System.out.println(Hex.toHexString(certificate.getEncoded()));
        System.out.println(Hex.toHexString(signedData.toASN1Structure().getEncoded(ASN1Encoding.DER)));
        System.out.println(Hex.toHexString(pair.getPrivate().getEncoded()));
    }
}
