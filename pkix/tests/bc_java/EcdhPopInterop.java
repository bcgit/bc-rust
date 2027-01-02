// The bc-java side of tests/operator/operator_ecdh_pop.rs: proof of possession of an ECDH key by a
// static key agreement, RFC 6955 Section 6, over SHA-256. bc-java has the structure, DhSigStatic; the
// computation is written out here over its provider.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar EcdhPopInterop.java check <pkcs10|crmf> <recipient's
//       PKCS #8 hex> <recipient's certificate hex> <request hex>
//       prints "ok" if the proof is right, as the recipient checks it.
//   java -cp ... EcdhPopInterop.java make <pkcs10|crmf> <requester's PKCS #8 hex> <requester's
//       SubjectPublicKeyInfo hex> <recipient's certificate hex>
//       prints a request with a proof for the recipient.

import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.CertRequest;
import org.bouncycastle.asn1.crmf.CertTemplateBuilder;
import org.bouncycastle.asn1.crmf.DhSigStatic;
import org.bouncycastle.asn1.crmf.PKMACValue;
import org.bouncycastle.asn1.crmf.POPOPrivKey;
import org.bouncycastle.asn1.crmf.ProofOfPossession;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.CertificationRequestInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.CertificateRequestMessageBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class EcdhPopInterop
{
    private static final AlgorithmIdentifier POP_SHA256 =
        new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.26"));

    public static void main(String[] args) throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        boolean crmf = args[1].equals("crmf");
        PrivateKey key = KeyFactory.getInstance("EC", "BC")
            .generatePrivate(new PKCS8EncodedKeySpec(fromHex(args[2])));
        if (args[0].equals("check"))
        {
            Certificate cert = Certificate.getInstance(fromHex(args[3]));
            AlgorithmIdentifier algorithm;
            byte[] value;
            byte[] text;
            SubjectPublicKeyInfo requester;
            if (crmf)
            {
                CertReqMsg msg = CertReqMsg.getInstance(fromHex(args[4]));
                check(msg.getPop().getType() == ProofOfPossession.TYPE_KEY_AGREEMENT);
                POPOPrivKey pop = POPOPrivKey.getInstance(msg.getPop().getObject());
                check(pop.getType() == POPOPrivKey.agreeMAC);
                PKMACValue mac = PKMACValue.getInstance(pop.getValue());
                algorithm = mac.getAlgId();
                value = mac.getValue().getOctets();
                text = msg.getCertReq().getEncoded("DER");
                requester = msg.getCertReq().getCertTemplate().getPublicKey();
            }
            else
            {
                CertificationRequest request = CertificationRequest.getInstance(fromHex(args[4]));
                algorithm = request.getSignatureAlgorithm();
                value = request.getSignature().getOctets();
                text = request.getCertificationRequestInfo().getEncoded("DER");
                requester = request.getCertificationRequestInfo().getSubjectPublicKeyInfo();
            }
            check(algorithm.equals(POP_SHA256));
            DhSigStatic proof = DhSigStatic.getInstance(value);
            check(proof.getIssuerAndSerial().equals(
                new IssuerAndSerialNumber(cert.getIssuer(), cert.getSerialNumber().getValue())));
            check(Arrays.equals(proof.getHashValue(), mac(key, requester, cert, text)));
            System.out.println("ok");
            return;
        }
        SubjectPublicKeyInfo requester = SubjectPublicKeyInfo.getInstance(fromHex(args[3]));
        Certificate cert = Certificate.getInstance(fromHex(args[4]));
        X500Name subject = new X500Name("CN=bc-java");
        if (crmf)
        {
            CertRequest request = new CertRequest(5,
                new CertTemplateBuilder().setSubject(subject).setPublicKey(requester).build(), null);
            PKMACValue mac = new PKMACValue(POP_SHA256,
                new DERBitString(proof(key, cert, request.getEncoded("DER"))));
            CertificateRequestMessage message =
                new CertificateRequestMessageBuilder(java.math.BigInteger.valueOf(5))
                    .setSubject(subject).setPublicKey(requester)
                    .setProofOfPossessionAgreeMAC(mac).build();
            System.out.println(toHex(message.getEncoded()));
        }
        else
        {
            CertificationRequestInfo info =
                new CertificationRequestInfo(subject, requester, new DERSet());
            System.out.println(toHex(new CertificationRequest(info, POP_SHA256,
                new DERBitString(proof(key, cert, info.getEncoded("DER")))).getEncoded("DER")));
        }
    }

    private static byte[] proof(PrivateKey key, Certificate cert, byte[] text) throws Exception
    {
        return new DhSigStatic(
            new IssuerAndSerialNumber(cert.getIssuer(), cert.getSerialNumber().getValue()),
            mac(key, cert.getSubjectPublicKeyInfo(), cert, text)).getEncoded("DER");
    }

    private static byte[] mac(PrivateKey key, SubjectPublicKeyInfo peer, Certificate cert, byte[] text)
        throws Exception
    {
        PublicKey peerKey = KeyFactory.getInstance("EC", "BC")
            .generatePublic(new X509EncodedKeySpec(peer.getEncoded("DER")));
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH", "BC");
        agreement.init(key);
        agreement.doPhase(peerKey, true);
        MessageDigest digest = MessageDigest.getInstance("SHA-256", "BC");
        digest.update(cert.getSubject().getEncoded("DER"));
        digest.update(agreement.generateSecret());
        digest.update(cert.getIssuer().getEncoded("DER"));
        Mac mac = Mac.getInstance("HmacSHA256", "BC");
        mac.init(new SecretKeySpec(digest.digest(), "HmacSHA256"));
        return mac.doFinal(text);
    }

    private static void check(boolean holds)
    {
        if (!holds)
        {
            throw new IllegalStateException("the proof is not right");
        }
    }

    private static byte[] fromHex(String s)
    {
        return org.bouncycastle.util.encoders.Hex.decode(s);
    }

    private static String toHex(byte[] bytes)
    {
        return org.bouncycastle.util.encoders.Hex.toHexString(bytes);
    }
}
