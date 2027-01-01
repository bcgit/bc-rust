// The bc-java side of tests/tsp/ers_bc_java.rs: RFC 4998 evidence records, in both directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar ErsInterop.java verify <certificate DER hex>
//           <record hex> <data hex>...
//       validates a record and its last time-stamp against the certificate, and that each
//       data object is present (several as one group), and prints "valid".
//   java -cp ... ErsInterop.java make <certificate DER hex> <private scalar hex>
//       prints the hex of three records bc-java makes for the octets "two" in a tree with
//       "one", "three" and "four": the initial one, that one after a time-stamp renewal,
//       and that one after a hash-tree renewal to SHA-512.

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECPrivateKeySpec;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStamp;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStampGenerator;
import org.bouncycastle.tsp.ers.ERSByteData;
import org.bouncycastle.tsp.ers.ERSData;
import org.bouncycastle.tsp.ers.ERSDataGroup;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;
import org.bouncycastle.tsp.ers.ERSEvidenceRecordGenerator;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

public class ErsInterop
{
    private static final String BC = "BC";
    // 2027-01-15T08:00:00Z, after every time-stamp of the test.
    private static final Date AT = new Date(1800000000000L);

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        X509Certificate certificate = (X509Certificate)CertificateFactory.getInstance("X.509", BC)
            .generateCertificate(new ByteArrayInputStream(Hex.decode(args[1])));
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
        if (args[0].equals("verify"))
        {
            ERSEvidenceRecord record = new ERSEvidenceRecord(Hex.decode(args[2]), digests);
            record.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(certificate));
            List<ERSData> objects = new ArrayList<ERSData>();
            for (int i = 3; i != args.length; i++)
            {
                objects.add(new ERSByteData(Hex.decode(args[i])));
            }
            ERSData data = objects.size() == 1 ? objects.get(0) : new ERSDataGroup(objects);
            record.validatePresent(data, AT);
            System.out.println("valid");
            return;
        }

        PrivateKey key = KeyFactory.getInstance("EC", BC).generatePrivate(new ECPrivateKeySpec(
            new BigInteger(1, Hex.decode(args[2])), ECNamedCurveTable.getParameterSpec("P-256")));
        DigestCalculator sha256 = digests.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));
        DigestCalculator sha512 = digests.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512));
        TimeStampTokenGenerator tokens = new TimeStampTokenGenerator(
            new JcaSimpleSignerInfoGeneratorBuilder().setProvider(BC)
                .build("SHA256withECDSA", key, certificate),
            sha256, new ASN1ObjectIdentifier("1.3.6.1.4.1.22554.5.1"));
        tokens.addCertificates(new JcaCertStore(Collections.singletonList(certificate)));
        TimeStampResponseGenerator tsa = new TimeStampResponseGenerator(tokens, TSPAlgorithms.ALLOWED);
        TimeStampRequestGenerator requests = new TimeStampRequestGenerator();
        requests.setCertReq(true);
        // 2026-12-10T17:00:00Z, and a minute later each time: within the certificate's
        // validity and, as bc-java's renewals require, not after the time they are run.
        long time = 1796922000000L;

        ERSData two = new ERSByteData(Strings.toByteArray("two"));
        ERSArchiveTimeStampGenerator generator = new ERSArchiveTimeStampGenerator(sha256);
        generator.addData(new ERSByteData(Strings.toByteArray("one")));
        generator.addData(two);
        generator.addData(new ERSByteData(Strings.toByteArray("three")));
        generator.addData(new ERSByteData(Strings.toByteArray("four")));
        TimeStampRequest request = generator.generateTimeStampRequest(requests);
        TimeStampResponse response = tsa.generate(request, BigInteger.valueOf(1), new Date(time));
        ERSEvidenceRecord record = null;
        ERSEvidenceRecordGenerator records = new ERSEvidenceRecordGenerator(digests);
        for (ERSArchiveTimeStamp archiveTimeStamp : generator.generateArchiveTimeStamps(response))
        {
            ERSEvidenceRecord candidate = records.generate(archiveTimeStamp);
            if (candidate.isContaining(two, AT))
            {
                record = candidate;
            }
        }
        System.out.println(Hex.toHexString(record.getEncoded()));

        request = record.generateTimeStampRenewalRequest(requests);
        response = tsa.generate(request, BigInteger.valueOf(2), new Date(time + 60000L));
        record = record.renewTimeStamp(response);
        System.out.println(Hex.toHexString(record.getEncoded()));

        request = record.generateHashRenewalRequest(sha512, two, requests);
        response = tsa.generate(request, BigInteger.valueOf(3), new Date(time + 120000L));
        record = record.renewHash(sha512, two, response);
        System.out.println(Hex.toHexString(record.getEncoded()));
    }
}
