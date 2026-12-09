import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Base64;
import java.util.Map;
import java.util.Properties;
import java.util.Scanner;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.opensaml.core.config.InitializationService;
import org.opensaml.security.x509.BasicX509Credential;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import pt.fccn.idp.cc.TestResponses;

/**
 * Pins what doGet sends to Autenticação.gov. The expected AuthnRequest in
 * {@code authn-request.expected.xml} was checked against the AuthnRequest of the servlet this one replaces
 * (the class deployed since 2019): identical once the ID, IssueInstant, digest, signature and certificate
 * are normalised. A change here changes what Autenticação.gov receives.
 */
public class CCExternalAuthServletAuthnRequestTest {

    private static final String KEY = "e1s1";
    private static final String AMA = "https://autenticacao.gov.pt/fa/Default.aspx";
    private static final String PASSWORD = "test-keystore-password";
    private static final String ALIAS = "ccidpnau";

    private static BasicX509Credential signer;

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    @BeforeClass
    public static void setUpClass() throws Exception {
        InitializationService.initialize();
        signer = TestResponses.newCredential(ALIAS);
    }

    @Test
    public void sendsTheSameAuthnRequestAsBefore() throws Exception {
        final CCExternalAuthServlet servlet = new CCExternalAuthServlet();
        servlet.propertiesPath = writeProperties(writeKeystore()).getPath();
        servlet.flow = new CCExternalAuthServlet.Flow() {
            @Override
            public String start(final HttpServletRequest request) {
                return KEY;
            }

            @Override
            public void finish(final String key, final HttpServletRequest request, final HttpServletResponse response) {
                throw new UnsupportedOperationException();
            }
        };
        final Map<String, Object> session = new ConcurrentHashMap<>();
        final Map<String, String> headers = new ConcurrentHashMap<>();
        final StringWriter body = new StringWriter();
        servlet.doGet(request(session), response(headers, body));

        assertEquals("text/html;charset=UTF-8", headers.get("Content-Type"));
        assertEquals("no-store", headers.get("Cache-Control"));
        final Matcher page = Pattern.compile("<html><body onload=\"document.forms\\[0\\].submit\\(\\)\">"
                + "<form action=\"" + Pattern.quote(AMA) + "\" method=\"post\">"
                + "<input type=\"hidden\" name=\"RelayState\" value=\"" + KEY + "\" />"
                + "<input type=\"hidden\" name=\"SAMLRequest\" value=\"([A-Za-z0-9+/=]+)\"/>"
                + "<noscript><div><input type=\"submit\" value=\"Continue\" /></div></noscript>"
                + "</form></body></html>").matcher(body.toString());
        assertTrue(body.toString(), page.matches());
        final String xml = new String(Base64.getDecoder().decode(page.group(1)), StandardCharsets.UTF_8);

        // The signature verifies with the IdP's key, over the AuthnRequest.
        final DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        final Document document = factory.newDocumentBuilder().parse(
                new java.io.ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        final Element root = document.getDocumentElement();
        root.setIdAttribute("ID", true);
        final DOMValidateContext context = new DOMValidateContext(signer.getPublicKey(),
                document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature").item(0));
        assertTrue(XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context));

        // The ID is fresh, and the one the POST will expect.
        final String id = root.getAttribute("ID");
        assertTrue(id, id.matches("_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"));
        assertEquals(id, session.get(CCExternalAuthServlet.PENDING_REQUEST_PREFIX + KEY));

        assertEquals(expected(), normalise(xml, id));
    }

    private static String normalise(final String xml, final String id) {
        return xml.replace(id, "_ID")
                .replaceAll("IssueInstant=\"[^\"]+\"", "IssueInstant=\"INSTANT\"")
                .replaceAll("(<(?:\\w+:)?DigestValue>)[^<]+<", "$1DIGEST<")
                .replaceAll("(<(?:\\w+:)?SignatureValue>)[^<]+<", "$1SIGNATURE<")
                .replaceAll("(<(?:\\w+:)?X509Certificate>)[^<]+<", "$1CERTIFICATE<");
    }

    private static String expected() throws Exception {
        try (InputStream in = CCExternalAuthServletAuthnRequestTest.class.getResourceAsStream("/authn-request.expected.xml");
                Scanner scanner = new Scanner(in, "UTF-8")) {
            return scanner.useDelimiter("\\A").next().trim();
        }
    }

    private File writeKeystore() throws Exception {
        final KeyStore keyStore = KeyStore.getInstance("JKS");
        keyStore.load(null, null);
        keyStore.setKeyEntry(ALIAS, signer.getPrivateKey(), PASSWORD.toCharArray(),
                new Certificate[] {signer.getEntityCertificate()});
        final File file = folder.newFile("keystore.jks");
        try (FileOutputStream out = new FileOutputStream(file)) {
            keyStore.store(out, PASSWORD.toCharArray());
        }
        return file;
    }

    /** The values production has in idp-custom.properties (as Properties reads them), apart from the keystore. */
    private File writeProperties(final File keystore) throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("idp.external.ama", AMA);
        properties.setProperty("idp.external.assertionURL", "https://idpproxy.nau.edu.pt/idp/Authn/External/CC");
        properties.setProperty("idp.external.providerName", "FCT");
        properties.setProperty("idp.external.FAAALevel", "3 "); // trailing space as in the template
        properties.setProperty("idp.external.attributeNS", "http://autenticacao.cartaodecidadao.pt/atributos");
        properties.setProperty("idp.external.issuer", "idpproxy.nau.edu.pt");
        properties.setProperty("idp.external.ccID", "http://interop.gov.pt/MDC/Cidadao/NIC");
        final String prefix = "http://interop.gov.pt/MDC/Cidadao/";
        final StringBuilder attributes = new StringBuilder();
        for (final String name : new String[] {"Passport", "NomeCompleto", "NomeProprio", "Nacionalidade",
                "NoDocumento", "NomeApelido", "DataNascimento", "TipoDocumento", "NumeroDeControlo", "NIF"}) {
            attributes.append(attributes.length() == 0 ? "" : ";").append(prefix).append(name);
        }
        properties.setProperty("idp.external.ccAttributes", attributes.toString());
        properties.setProperty("idp.external.keystore.type", "JKS");
        properties.setProperty("idp.external.keystore.location", keystore.getPath());
        properties.setProperty("idp.external.keystore.password", PASSWORD);
        properties.setProperty("idp.external.keystore.alias", ALIAS);
        final File file = folder.newFile("idp-custom.properties");
        try (Writer out = new OutputStreamWriter(new FileOutputStream(file), StandardCharsets.ISO_8859_1)) {
            properties.store(out, null);
        }
        return file;
    }

    private static HttpServletRequest request(final Map<String, Object> sessionAttributes) {
        final HttpSession session = proxy(HttpSession.class, (method, args) -> {
            switch (method) {
                case "getId":
                    return "session-1";
                case "setAttribute":
                    sessionAttributes.put((String) args[0], args[1]);
                    return null;
                default:
                    throw new UnsupportedOperationException(method);
            }
        });
        return proxy(HttpServletRequest.class, (method, args) -> {
            if ("getSession".equals(method) && (args == null || args.length == 0)) {
                return session;
            }
            throw new UnsupportedOperationException(method);
        });
    }

    private static HttpServletResponse response(final Map<String, String> headers, final StringWriter body) {
        final PrintWriter writer = new PrintWriter(body);
        return proxy(HttpServletResponse.class, (method, args) -> {
            switch (method) {
                case "setContentType":
                    headers.put("Content-Type", (String) args[0]);
                    return null;
                case "setHeader":
                    headers.put((String) args[0], (String) args[1]);
                    return null;
                case "getWriter":
                    return writer;
                default:
                    throw new UnsupportedOperationException(method);
            }
        });
    }

    private interface Handler {
        Object handle(String method, Object[] args) throws Exception;
    }

    private static <T> T proxy(final Class<T> type, final Handler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (target, method, args) -> handler.handle(method.getName(), args)));
    }
}
