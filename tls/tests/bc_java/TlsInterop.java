import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;
import javax.net.ssl.*;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;

/**
 * A TLS 1.3 handshake and a line each way with BCJSSE, for tests/mldsa_tests.rs and
 * tests/shangmi_tests.rs.
 * Arguments: server|client port roots.der key.p8|- chain.der|- auth|noauth group
 * [schemes suite [count]], the first two for the signature schemes and the one cipher
 * suite of a profile that is not BCJSSE's default, and count for lines of that many
 * "from java" and "from rust", reported as "from rust*count".
 * A server given port 0 takes a free one and prints it after READY.
 */
public class TlsInterop {
    static List<java.security.cert.Certificate> certs(CertificateFactory cf, String path) throws Exception {
        List<java.security.cert.Certificate> out = new ArrayList<>();
        InputStream in = new ByteArrayInputStream(Files.readAllBytes(Paths.get(path)));
        while (in.available() > 0) out.add(cf.generateCertificate(in));
        return out;
    }
    public static void main(String[] a) throws Exception {
        String mode = a[0]; int port = Integer.parseInt(a[1]);
        boolean auth = a[5].equals("auth");
        System.setProperty("jdk.tls.namedGroups", a[6]);
        String schemes = a.length > 7 ? a[7] : "mldsa44, mldsa65, mldsa87, ecdsa_secp256r1_sha256, ed25519, rsa_pss_rsae_sha256";
        String[] suites = a.length > 8 ? new String[] { a[8] } : null;
        System.setProperty("jdk.tls.client.SignatureSchemes", schemes);
        System.setProperty("jdk.tls.server.SignatureSchemes", schemes);
        // The JDK's own EC provider does not have the SM2 curve: BC goes before it for the profile.
        if (suites != null) Security.insertProviderAt(new BouncyCastleProvider(), 1);
        else Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastleJsseProvider());
        CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
        KeyStore ts = KeyStore.getInstance("PKCS12", "BC"); ts.load(null, null);
        int i = 0;
        for (java.security.cert.Certificate c : certs(cf, a[2])) ts.setCertificateEntry("root" + i++, c);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", "BCJSSE"); tmf.init(ts);
        KeyManager[] kms = null;
        if (!a[3].equals("-")) {
            byte[] p8 = Files.readAllBytes(Paths.get(a[3]));
            String alg = PrivateKeyInfo.getInstance(p8).getPrivateKeyAlgorithm().getAlgorithm().getId();
            PrivateKey sk = KeyFactory.getInstance(alg, "BC").generatePrivate(new PKCS8EncodedKeySpec(p8));
            KeyStore ks = KeyStore.getInstance("PKCS12", "BC"); ks.load(null, null);
            ks.setKeyEntry("k", sk, new char[0], certs(cf, a[4]).toArray(new java.security.cert.Certificate[0]));
            KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", "BCJSSE"); kmf.init(ks, new char[0]);
            kms = kmf.getKeyManagers();
        }
        SSLContext ctx = SSLContext.getInstance("TLSv1.3", "BCJSSE");
        ctx.init(kms, tmf.getTrustManagers(), new SecureRandom());
        SSLSocket s;
        if (mode.equals("server")) {
            SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(port);
            ss.setEnabledProtocols(new String[] { "TLSv1.3" });
            if (suites != null) ss.setEnabledCipherSuites(suites);
            ss.setNeedClientAuth(auth);
            ss.setSoTimeout(20000);
            System.out.println("READY " + ss.getLocalPort()); System.out.flush();
            s = (SSLSocket) ss.accept();
        } else {
            s = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", port);
            s.setEnabledProtocols(new String[] { "TLSv1.3" });
            if (suites != null) s.setEnabledCipherSuites(suites);
        }
        s.setSoTimeout(8000);
        s.startHandshake();
        SSLSession session = s.getSession();
        String peer = "-";
        try { peer = ((java.security.cert.X509Certificate) session.getPeerCertificates()[0]).getPublicKey().getAlgorithm(); } catch (SSLPeerUnverifiedException e) { }
        String local = session.getLocalCertificates() == null ? "-" : ((java.security.cert.X509Certificate) session.getLocalCertificates()[0]).getPublicKey().getAlgorithm();
        OutputStream out = s.getOutputStream();
        BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream()));
        int count = a.length > 9 ? Integer.parseInt(a[9]) : 1;
        byte[] mine = ("from java".repeat(count) + "\n").getBytes();
        String line;
        if (mode.equals("server")) { line = in.readLine(); out.write(mine); out.flush(); }
        else { out.write(mine); out.flush(); line = in.readLine(); }
        if (count > 1 && "from rust".repeat(count).equals(line)) line = "from rust*" + count;
        System.out.println("OK suite=" + session.getCipherSuite() + " peer=" + peer + " local=" + local + " line=" + line);
        System.out.flush();
        s.close();
    }
}
