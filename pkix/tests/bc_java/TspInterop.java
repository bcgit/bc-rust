// The bc-java side of tests/tsp/tsp_bc_java.rs: RFC 3161 time-stamp responses, in both
// directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar TspInterop.java make <certificate DER hex>
//           <PKCS #8 key hex> <request hex> <SHA-1|SHA-256|SHA-512>
//       prints the hex of the response bc-java's TSA gives to the request, its certificate
//       identified under that digest; these are the fixtures in the test.
//   java -cp ... TspInterop.java verify <certificate DER hex> <request hex> <response hex>
//       validates a response against its request and the token against the certificate,
//       and prints the token's time.

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Collections;
import java.util.Date;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.encoders.Hex;

public class TspInterop
{
    private static final String BC = "BC";

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        X509Certificate certificate = (X509Certificate)CertificateFactory.getInstance("X.509", BC)
            .generateCertificate(new ByteArrayInputStream(Hex.decode(args[1])));
        if (args[0].equals("make"))
        {
            PrivateKey key = KeyFactory.getInstance("EC", BC)
                .generatePrivate(new PKCS8EncodedKeySpec(Hex.decode(args[2])));
            TimeStampRequest request = new TimeStampRequest(Hex.decode(args[3]));
            DigestCalculator digest = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build()
                .get(new DefaultDigestAlgorithmIdentifierFinder().find(args[4]));
            TimeStampTokenGenerator tokens = new TimeStampTokenGenerator(
                new JcaSimpleSignerInfoGeneratorBuilder().setProvider(BC)
                    .build("SHA256withECDSA", key, certificate),
                digest, new ASN1ObjectIdentifier("1.3.6.1.4.1.22554.5.1"));
            tokens.addCertificates(new JcaCertStore(Collections.singletonList(certificate)));
            TimeStampResponseGenerator responses =
                new TimeStampResponseGenerator(tokens, TSPAlgorithms.ALLOWED);
            // 2026-12-11T09:30:00Z.
            TimeStampResponse response =
                responses.generate(request, BigInteger.valueOf(0x3C), new Date(1796981400000L));
            System.out.println(Hex.toHexString(response.getEncoded()));
        }
        else
        {
            TimeStampRequest request = new TimeStampRequest(Hex.decode(args[2]));
            TimeStampResponse response = new TimeStampResponse(Hex.decode(args[3]));
            response.validate(request);
            TimeStampToken token = response.getTimeStampToken();
            token.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(certificate));
            System.out.println("valid: " + token.getTimeStampInfo().getGenTime().getTime());
        }
    }
}
