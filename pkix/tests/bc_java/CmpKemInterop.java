// The bc-java side of tests/cmp/cmp_kem_mac.rs: RFC 9810 Section 5.1.3.4, both parties.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmpKemInterop.java encapsulate <SPKI hex> <transactionID hex>
//       prints the hex of an unprotected genp with a ciphertext for the key, and of the shared secret.
//   java -cp ... CmpKemInterop.java verify <shared secret hex> <PKIMessage hex>
//       checks the message's protection and prints "valid" or "invalid".
//   java -cp ... CmpKemInterop.java protect <PrivateKeyInfo hex> <PKIMessage hex> <hash> <MAC>
//       prints the hex of a pkiconf under the key made from the ciphertext in the message, with
//       HKDF over the hash, SHA-256 or SHA-512, and HMAC over the MAC's.
//
// bc-java 1.88 has the messages, ML-KEM, HKDF and HMAC and no calculator for this protection. Its
// KemOtherInfo is that of a draft before the RFC, with the nonces, the length, the MAC and the
// ciphertext in it, and so KemOtherInfo is put together here; its KemBMParameter has no kemContext.

import java.security.SecureRandom;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.cmp.CMPObjectIdentifiers;
import org.bouncycastle.asn1.cmp.GenRepContent;
import org.bouncycastle.asn1.cmp.InfoTypeAndValue;
import org.bouncycastle.asn1.cmp.KemBMParameter;
import org.bouncycastle.asn1.cmp.KemCiphertextInfo;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIHeaderBuilder;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.cmp.ProtectedPart;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;

public class CmpKemInterop
{
    private static final GeneralName NAME = new GeneralName(new X500Name("CN=bc-java"));

    public static void main(String[] args)
        throws Exception
    {
        if (args[0].equals("encapsulate"))
        {
            encapsulate(Hex.decode(args[1]), Hex.decode(args[2]));
        }
        else if (args[0].equals("verify"))
        {
            PKIMessage message = PKIMessage.getInstance(Hex.decode(args[2]));
            byte[] mac = mac(Hex.decode(args[1]), message.getHeader(), message.getBody());
            System.out.println(
                Arrays.constantTimeAreEqual(mac, message.getProtection().getOctets()) ? "valid" : "invalid");
        }
        else
        {
            protect(Hex.decode(args[1]), PKIMessage.getInstance(Hex.decode(args[2])), args[3], args[4]);
        }
    }

    private static Digest digest(boolean sha512)
    {
        return sha512 ? new SHA512Digest() : new SHA256Digest();
    }

    /** The MAC of a message under the key that its protectionAlg derives from the shared secret. */
    private static byte[] mac(byte[] secret, PKIHeader header, PKIBody body)
        throws Exception
    {
        AlgorithmIdentifier algorithm = header.getProtectionAlg();
        if (!algorithm.getAlgorithm().equals(CMPObjectIdentifiers.kemBasedMac))
        {
            throw new IllegalArgumentException("not a KEM-based MAC");
        }
        KemBMParameter parameters = KemBMParameter.getInstance(algorithm.getParameters());
        ASN1EncodableVector info = new ASN1EncodableVector();
        info.add(new DERSequence(new DERUTF8String("CMP-KEM")));
        info.add(header.getTransactionID());

        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(digest(
            parameters.getKdf().getAlgorithm().equals(PKCSObjectIdentifiers.id_alg_hkdf_with_sha512)));
        hkdf.init(new HKDFParameters(secret, null, new DERSequence(info).getEncoded(ASN1Encoding.DER)));
        byte[] key = new byte[parameters.getLen().intValueExact()];
        hkdf.generateBytes(key, 0, key.length);

        HMac hmac = new HMac(digest(
            parameters.getMac().getAlgorithm().equals(PKCSObjectIdentifiers.id_hmacWithSHA512)));
        hmac.init(new KeyParameter(key));
        byte[] part = new ProtectedPart(header, body).getEncoded(ASN1Encoding.DER);
        hmac.update(part, 0, part.length);
        byte[] mac = new byte[hmac.getMacSize()];
        hmac.doFinal(mac, 0);
        return mac;
    }

    private static PKIHeaderBuilder header(byte[] transactionID)
    {
        return new PKIHeaderBuilder(PKIHeader.CMP_2021, NAME, NAME)
            .setTransactionID(transactionID).setSenderNonce(new byte[16]);
    }

    private static void encapsulate(byte[] spki, byte[] transactionID)
        throws Exception
    {
        SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(spki);
        SecretWithEncapsulation made =
            new MLKEMGenerator(new SecureRandom()).generateEncapsulated(PublicKeyFactory.createKey(info));
        KemCiphertextInfo ciphertext =
            new KemCiphertextInfo(info.getAlgorithm(), new DEROctetString(made.getEncapsulation()));
        PKIBody body = new PKIBody(PKIBody.TYPE_GEN_REP, new GenRepContent(
            new InfoTypeAndValue(CMPObjectIdentifiers.id_it_KemCiphertextInfo, ciphertext)));
        System.out.println(Hex.toHexString(
            new PKIMessage(header(transactionID).build(), body).getEncoded(ASN1Encoding.DER)));
        System.out.println(Hex.toHexString(made.getSecret()));
    }

    private static void protect(byte[] privateKey, PKIMessage received, String hash, String mac)
        throws Exception
    {
        InfoTypeAndValue[] entries = received.getHeader().getGeneralInfo();
        KemCiphertextInfo ciphertext = KemCiphertextInfo.getInstance(entries[0].getInfoValue());
        byte[] secret = new MLKEMExtractor((MLKEMPrivateKeyParameters)PrivateKeyFactory.createKey(
            PrivateKeyInfo.getInstance(privateKey))).extractSecret(
                ASN1OctetString.getInstance(ciphertext.getCt()).getOctets());
        ASN1ObjectIdentifier hkdf = hash.equals("SHA-512")
            ? PKCSObjectIdentifiers.id_alg_hkdf_with_sha512 : PKCSObjectIdentifiers.id_alg_hkdf_with_sha256;
        boolean sha512 = mac.equals("SHA-512");
        AlgorithmIdentifier hmac = new AlgorithmIdentifier(
            sha512 ? PKCSObjectIdentifiers.id_hmacWithSHA512 : PKCSObjectIdentifiers.id_hmacWithSHA256,
            DERNull.INSTANCE);
        PKIHeader header = header(received.getHeader().getTransactionID().getOctets())
            .setProtectionAlg(new AlgorithmIdentifier(CMPObjectIdentifiers.kemBasedMac,
                new KemBMParameter(new AlgorithmIdentifier(hkdf), sha512 ? 64 : 32, hmac)))
            .build();
        PKIBody body = new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);
        PKIMessage message =
            new PKIMessage(header, body, new DERBitString(mac(secret, header, body)));
        System.out.println(Hex.toHexString(message.getEncoded(ASN1Encoding.DER)));
    }
}
