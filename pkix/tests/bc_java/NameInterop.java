// The bc-java side of tests/x509/x509_name_display.rs: distinguished names as strings.
//
//   java -cp bcprov.jar NameInterop.java <RFC4519Style|BCStrictStyle|BCStyle> <Name DER hex>...
//       prints each name as X500Name.toString() gives it under the style, one to a line.

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameStyle;
import org.bouncycastle.asn1.x500.style.BCStrictStyle;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.RFC4519Style;
import org.bouncycastle.util.encoders.Hex;

public class NameInterop
{
    public static void main(String[] args)
    {
        X500NameStyle style = args[0].equals("RFC4519Style") ? RFC4519Style.INSTANCE
            : args[0].equals("BCStrictStyle") ? BCStrictStyle.INSTANCE : BCStyle.INSTANCE;
        for (int i = 1; i != args.length; i++)
        {
            System.out.println(X500Name.getInstance(style, Hex.decode(args[i])).toString());
        }
    }
}
